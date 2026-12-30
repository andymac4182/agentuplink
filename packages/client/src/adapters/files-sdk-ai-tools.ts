/**
 * Narrow the pinned Files SDK AI tools to one already-authorized Files adapter.
 *
 * The upstream `createFileTools()` also returns URL tools and assumes the
 * bucket supports every file operation. This factory calls the pinned
 * `files-sdk/ai-sdk` individual factories supplied by the application, adds
 * only operations advertised by the shared client, and replaces the upstream
 * download executor with a range-bounded read. The model never receives the
 * endpoint, token, service ID, or an adapter escape hatch.
 *
 * The optional package is passed in by the application. This module contains
 * type-only references to Files SDK, AI SDK and the upstream tool factories;
 * importing the core package therefore does not load any optional peer.
 */

import type { Files } from 'files-sdk';
import type {
  copyFile,
  deleteFile,
  downloadFile,
  getFileMetadata,
  listFiles,
  uploadFile,
} from 'files-sdk/ai-sdk';

import type { RemoteFilesystem } from '../filesystem.ts';
import { FilesystemError } from '../errors.ts';
import type { FilesAdapter } from './files-sdk.ts';

/** The upstream individual factories used by this filtered adapter. */
export interface FilesSdkAiFactories {
  copyFile: typeof copyFile;
  deleteFile: typeof deleteFile;
  downloadFile: typeof downloadFile;
  getFileMetadata: typeof getFileMetadata;
  listFiles: typeof listFiles;
  uploadFile: typeof uploadFile;
}

type FilesSdkToolSet = {
  [Name in keyof FilesSdkAiFactories]?: ReturnType<FilesSdkAiFactories[Name]>;
};

/** Default content ceiling for one model-facing download. */
export const DEFAULT_FILES_SDK_DOWNLOAD_BYTES = 64 * 1024;
/** Maximum accepted by the pinned files-sdk 3.2.2 download input schema. */
const FILES_SDK_DOWNLOAD_INPUT_MAX_BYTES = 10 * 1024 * 1024;

export interface FilesSdkAiToolsOptions {
  /** The shared, grant-bound client used by the Files adapter. */
  remote: RemoteFilesystem;
  /** A `Files` instance constructed over `createFilesAdapter({ remote })`. */
  files: Files<FilesAdapter>;
  /** The application's imports from the exact-pinned `files-sdk/ai-sdk`. */
  factories: FilesSdkAiFactories;
  /** A further per-tool ceiling, never wider than the descriptor's read bound. */
  maxDownloadBytes?: number | undefined;
  /** Additional application narrowing. This cannot grant an operation. */
  readOnly?: boolean | undefined;
}

type DownloadTool = ReturnType<FilesSdkAiFactories['downloadFile']>;
type DownloadExecute = NonNullable<DownloadTool['execute']>;
type DownloadInput = Parameters<DownloadExecute>[0];
type DownloadExecutionOptions = Parameters<DownloadExecute>[1];
type UploadTool = ReturnType<FilesSdkAiFactories['uploadFile']>;
type UploadExecute = NonNullable<UploadTool['execute']>;
type UploadInput = Parameters<UploadExecute>[0];
type UploadExecutionOptions = Parameters<UploadExecute>[1];
type DownloadOutput = {
  content: string;
  contentType: string;
  encoding: 'base64' | 'text';
  key: string;
  size: number;
};
export type FilesSdkAiTools = FilesSdkToolSet;

export function createFilesSdkAiTools(options: FilesSdkAiToolsOptions): FilesSdkAiTools {
  const { remote, files } = options;
  if (files.raw !== remote) {
    throw new FilesystemError({
      code: 'EINVAL',
      operation: 'createFilesSdkAiTools',
      outcome: 'not_started',
      retryable: false,
    });
  }

  const maxDownloadBytes = checkedDownloadLimit(options.maxDownloadBytes, remote);
  const canStat = remote.supports('stat');
  const canList = canStat && remote.supports('readDirectory');
  const canDownload = canStat && remote.supports('readStream');
  const canWrite =
    options.readOnly !== true &&
    !files.isReadOnly &&
    !remote.descriptor.root.readOnly;

  const tools: FilesSdkAiTools = {};

  if (canList) {
    tools.listFiles = options.factories.listFiles(files);
  }
  if (canStat) {
    tools.getFileMetadata = options.factories.getFileMetadata(files);
  }
  if (canDownload) {
    tools.downloadFile = boundedDownloadTool(
      options.factories.downloadFile(files),
      files,
      maxDownloadBytes,
    );
  }
  if (canWrite && remote.supports('writeStream')) {
    tools.uploadFile = boundedUploadTool(options.factories.uploadFile(files));
  }
  if (canWrite && canStat && remote.supports('remove')) {
    tools.deleteFile = options.factories.deleteFile(files);
  }
  if (
    canWrite &&
    remote.supports('copy') &&
    remote.supports('readStream') &&
    remote.supports('writeStream')
  ) {
    tools.copyFile = options.factories.copyFile(files);
  }

  // `getFileUrl` and `signUploadUrl` are intentionally not in the factory
  // type or result: this endpoint has no URL capability.
  return tools;
}

function checkedDownloadLimit(value: number | undefined, remote: RemoteFilesystem): number {
  const limit = value ?? Math.min(
    DEFAULT_FILES_SDK_DOWNLOAD_BYTES,
    remote.descriptor.limits.maxBufferedFileBytes,
    FILES_SDK_DOWNLOAD_INPUT_MAX_BYTES,
  );
  if (
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > remote.descriptor.limits.maxBufferedFileBytes ||
    limit > FILES_SDK_DOWNLOAD_INPUT_MAX_BYTES
  ) {
    throw new FilesystemError({
      code: 'EINVAL',
      operation: 'createFilesSdkAiTools:maxDownloadBytes',
      outcome: 'not_started',
      retryable: false,
    });
  }
  return limit;
}

function boundedDownloadTool(
  tool: DownloadTool,
  files: Files<FilesAdapter>,
  maximumBytes: number,
): DownloadTool {
  if (tool.execute === undefined) {
    throw new FilesystemError({
      code: 'ENOTSUP',
      operation: 'createFilesSdkAiTools:downloadFile',
      outcome: 'not_started',
      retryable: false,
    });
  }

  Object.defineProperty(tool, 'description', {
    value:
      `Download from the granted filesystem. The maximum is ${maximumBytes} received bytes ` +
      '(or a smaller maxBytes input). Text is UTF-8 decoded and binary output is base64.',
    configurable: true,
    enumerable: true,
    writable: true,
  });
  tool.execute = async (input: DownloadInput, execution: DownloadExecutionOptions): Promise<DownloadOutput> => {
    const requestedBytes = input.maxBytes ?? maximumBytes;
    if (
      !Number.isSafeInteger(requestedBytes) ||
      requestedBytes < 1 ||
      requestedBytes > maximumBytes
    ) {
      throw new FilesystemError({
        code: 'EFBIG',
        operation: 'downloadFile:limit',
        outcome: 'not_started',
        retryable: false,
      });
    }

    const signal = execution.abortSignal;
    const info = await files.head(input.key, signal === undefined ? undefined : { signal });
    if (info.size > requestedBytes) {
      throw tooLarge('downloadFile:head', 'not_started');
    }

    // The range is inclusive. Asking for one byte past the requested limit
    // lets the executor detect a file that grew after `head()` while the
    // shared client never requests an unbounded stream.
    const file = await files.download(input.key, {
      range: { start: 0, end: requestedBytes },
      ...(signal === undefined ? {} : { signal }),
    });
    if (file.size > requestedBytes) {
      throw tooLarge('downloadFile:range', 'not_started');
    }

    const bytes = await readBounded(file.stream(), requestedBytes);
    return {
      content: input.binary === true ? Buffer.from(bytes).toString('base64') : new TextDecoder().decode(bytes),
      contentType: file.contentType,
      encoding: input.binary === true ? 'base64' : 'text',
      key: file.key,
      size: bytes.byteLength,
    };
  };
  return tool;
}

function boundedUploadTool(tool: UploadTool): UploadTool {
  const execute = tool.execute;
  if (execute === undefined) {
    throw new FilesystemError({
      code: 'ENOTSUP',
      operation: 'createFilesSdkAiTools:uploadFile',
      outcome: 'not_started',
      retryable: false,
    });
  }
  Object.defineProperty(tool, 'description', {
    value: 'Upload text or base64 bytes to a key in the granted filesystem. Metadata, cache-control and content type are unsupported.',
    configurable: true,
    enumerable: true,
    writable: true,
  });
  tool.execute = (input: UploadInput, execution: UploadExecutionOptions) => {
    if (
      input.contentType !== undefined ||
      input.cacheControl !== undefined ||
      input.metadata !== undefined
    ) {
      throw new FilesystemError({
        code: 'ENOTSUP',
        operation: 'uploadFile:unsupported-metadata',
        outcome: 'not_started',
        retryable: false,
      });
    }
    return execute(input, execution);
  };
  return tool;
}

async function readBounded(stream: ReadableStream<Uint8Array>, maximumBytes: number): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done === true) {
        break;
      }
      const chunk = next.value;
      total += chunk.byteLength;
      if (total > maximumBytes) {
        try {
          await reader.cancel();
        } catch {
          // Preserve the bound failure; cancel errors carry no useful result.
        }
        throw tooLarge('downloadFile:received', 'failed');
      }
      if (chunk.byteLength > 0) chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }

  const result = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

function tooLarge(operation: string, outcome: 'failed' | 'not_started'): FilesystemError {
  return new FilesystemError({ code: 'EFBIG', operation, outcome, retryable: false });
}
