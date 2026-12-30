/**
 * Wrap the pinned `bash-tool` Bash function with the filesystem adapter's
 * bounded ambiguity side channel.
 *
 * `bash-tool` is supplied by the application as an optional peer. We create a
 * fresh just-bash instance over a fresh `TunnelJustBashFilesystem`, keep its
 * default network, JavaScript and Python features disabled, and return only
 * the `bash` tool. The upstream `readFile` and `writeFile` helpers buffer text
 * and do not preserve arbitrary binary bytes, so they are not exposed here.
 */

import type { BashToolkit, CommandResult, CreateBashToolOptions } from 'bash-tool';
import type { Bash, BashOptions } from 'just-bash';

import type { RemoteFilesystem } from '../filesystem.ts';
import {
  REQUIRED_DEFENSE_EXCLUSIONS,
  TunnelJustBashFilesystem,
  type DrainedFailures,
} from './just-bash.ts';

type BashConstructor = new (options: BashOptions) => Bash;
type BashToolFactory = (options: CreateBashToolOptions) => Promise<BashToolkit>;

export interface TunnelBashToolOptions {
  remote: RemoteFilesystem;
  /** The exact-pinned `Bash` constructor from `just-bash`. */
  Bash: BashConstructor;
  /** The exact-pinned `createBashTool` from `bash-tool`. */
  createBashTool: BashToolFactory;
  /** Per-execution bound on ambiguous mutation records, an integer from zero to 64. */
  maxOperationFailures?: number | undefined;
}

export interface BashToolResult extends CommandResult {
  /** Structured mutation outcomes that the shell's stdout/exit code cannot carry. */
  operationFailures: DrainedFailures;
}

export class BashToolExecutionError extends Error {
  readonly operationFailures: DrainedFailures;

  constructor(cause: unknown, operationFailures: DrainedFailures) {
    super('bash-tool execution failed', { cause });
    this.name = 'BashToolExecutionError';
    this.operationFailures = operationFailures;
  }
}

type UpstreamBashTool = BashToolkit['bash'];
type UpstreamBashExecute = NonNullable<UpstreamBashTool['execute']>;
type BashExecuteArguments = Parameters<UpstreamBashExecute>;

export type TunnelBashTool = Omit<UpstreamBashTool, 'execute'> & {
  execute: WrappedBashExecute;
};

type WrappedBashExecute = (...args: BashExecuteArguments) => Promise<BashToolResult>;

export interface TunnelBashTools {
  bash: TunnelBashTool;
  tools: { bash: TunnelBashTool };
}

const TOOL_PROMPT = [
  'Use the in-process shell and the configured virtual filesystem.',
  'The shell returns text. Use a binary file API when byte fidelity matters.',
  'After a failed execution, inspect operationFailures before deciding whether a mutation can be retried.',
].join(' ');
/** Keep bash-tool 1.3.19's documented output ceiling explicit at construction. */
const MAX_BASH_TOOL_OUTPUT_LENGTH = 30_000;

interface BashScope {
  tool: UpstreamBashTool;
  filesystem: TunnelJustBashFilesystem;
  execute: UpstreamBashExecute;
}

async function createScope(options: TunnelBashToolOptions): Promise<BashScope> {
  const filesystem = new TunnelJustBashFilesystem({
    remote: options.remote,
    ...(options.maxOperationFailures === undefined
      ? {}
      : { maxOperationFailures: options.maxOperationFailures }),
  });
  const bash = new options.Bash({
    fs: filesystem,
    cwd: '/',
    defenseInDepth: { excludeViolationTypes: [...REQUIRED_DEFENSE_EXCLUSIONS] },
  });
  const toolkit = await options.createBashTool({
    sandbox: bash,
    destination: '/',
    maxOutputLength: MAX_BASH_TOOL_OUTPUT_LENGTH,
    promptOptions: { toolPrompt: TOOL_PROMPT },
  });

  if (toolkit.bash.execute === undefined) {
    throw new BashToolExecutionError(new Error('bash-tool returned no executable bash tool'), {
      entries: [],
      dropped: 0,
    });
  }
  return { tool: toolkit.bash, filesystem, execute: toolkit.bash.execute };
}

export async function createTunnelBashTool(options: TunnelBashToolOptions): Promise<TunnelBashTools> {
  const configuration = { ...options };
  const primary = await createScope(configuration);
  let primaryBusy = false;

  const wrappedExecute: WrappedBashExecute = async (...args) => {
    // Claim the usual shell before yielding. Each overlapping invocation
    // needs its own failure queue, even when the remote connection is shared.
    const usePrimary = !primaryBusy;
    if (usePrimary) primaryBusy = true;
    let scope: BashScope | undefined;
    try {
      scope = usePrimary ? primary : await createScope(configuration);
      const result = await scope.execute(...args);
      if (isAsyncIterable(result)) {
        throw new Error('streaming bash-tool results are unsupported by this wrapper');
      }
      return { ...result, operationFailures: scope.filesystem.drainOperationFailures() };
    } catch (cause) {
      const failures = scope?.filesystem.drainOperationFailures() ?? { entries: [], dropped: 0 };
      throw new BashToolExecutionError(cause, failures);
    } finally {
      if (usePrimary) primaryBusy = false;
    }
  };

  const wrappedBash: TunnelBashTool = { ...primary.tool, execute: wrappedExecute };
  return { bash: wrappedBash, tools: { bash: wrappedBash } };
}

function isAsyncIterable(value: CommandResult | AsyncIterable<CommandResult>): value is AsyncIterable<CommandResult> {
  return Symbol.asyncIterator in Object(value);
}
