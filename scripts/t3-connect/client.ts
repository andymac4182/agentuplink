// T3 Code's own client library against T3 Connect: what its web,
// desktop and mobile apps run once the user is signed in.  `verify.mjs`
// starts it; it prints one JSON value.
import { webcrypto } from "node:crypto";
import { createRequire } from "node:module";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

const [, , t3code, command, relayUrl, session, accountId, environmentId] = process.argv;
const runtime = path.join(t3code, "packages/client-runtime");
const require = createRequire(path.join(runtime, "package.json"));
const load = (file: string) => import(pathToFileURL(file).href);
const effect = (name: string) => load(require.resolve(`effect/${name}`));
const source = (file: string) => load(path.join(runtime, "src", file));

const [Effect, Layer, Option, Clock, FetchHttpClient, Digest, SecureRandom] = await Promise.all([
  effect("Effect"),
  effect("Layer"),
  effect("Option"),
  effect("Clock"),
  effect("http/FetchHttpClient"),
  effect("crypto/Digest"),
  effect("crypto/SecureRandom"),
]);
const [
  relay,
  proof,
  authorization,
  tokens,
  credentials,
  capabilities,
  protocol,
  pairing,
  endpoints,
] = await Promise.all([
  source("relay/managedRelay.ts"),
  source("relay/dpopProof.ts"),
  source("authorization/service.ts"),
  source("authorization/tokenStore.ts"),
  source("connection/credentialStore.ts"),
  source("platform/capabilities.ts"),
  source("connection/compatibility.ts"),
  source("authorization/remote.ts"),
  source("environment/endpoint.ts"),
]);
const contract = await load(path.join(t3code, "packages/contracts/src/relay.ts"));

const algorithm = { name: "ECDSA", namedCurve: "P-256" } as const;
const pair = await webcrypto.subtle.generateKey(algorithm, false, ["sign"]);
const { kty, crv, x, y } = await webcrypto.subtle.exportKey("jwk", pair.publicKey);
const signer = proof.layerSigner({
  keyStore: "indexed-db",
  loadOrCreateKey: Effect.succeed({
    publicJwk: { kty, crv, x, y },
    sign: (input: Uint8Array) =>
      Effect.promise(async () => {
        const hash = { name: "ECDSA", hash: "SHA-256" };
        return new Uint8Array(await webcrypto.subtle.sign(hash, pair.privateKey, input));
      }),
  }),
});

const remembered = new Map<string, unknown>();
const platform = Layer.mergeAll(
  Layer.succeed(capabilities.CloudSession, {
    identity: Effect.succeed(Option.some({ accountId })),
    clerkToken: Effect.succeed(session),
  }),
  Layer.succeed(capabilities.RelayDeviceIdentity, { deviceId: Effect.succeedNone }),
  Layer.succeed(capabilities.ClientPresentation, {
    metadata: { label: "Check", deviceType: "desktop", os: "linux", surface: "web" },
  }),
  Layer.succeed(tokens.RemoteDpopAccessTokenStore, {
    get: (id: string) => Effect.sync(() => Option.fromNullishOr(remembered.get(id))),
    put: (token: { environmentId: string }) =>
      Effect.sync(() => void remembered.set(token.environmentId, token)),
    remove: (id: string) => Effect.sync(() => void remembered.delete(id)),
  }),
  Layer.succeed(credentials.ConnectionCredentialStore, {
    get: () => Effect.succeedNone,
    put: () => Effect.void,
    remove: () => Effect.void,
  }),
);
const layer = authorization
  .layerWithOptions()
  .pipe(
    Layer.provideMerge(relay.layer({ relayUrl, clientId: contract.RelayWebClientId })),
    Layer.provideMerge(signer),
    Layer.provideMerge(platform),
    Layer.provideMerge(FetchHttpClient.layer),
    Layer.provideMerge(Digest.layerWebCrypto),
    Layer.provideMerge(SecureRandom.layerWebCrypto),
  );

/** One request over the environment's WebSocket, as T3 Code's RPC frames it. */
const call = (url: string, tag: string) =>
  new Promise<unknown>((resolve, reject) => {
    const socket = new WebSocket(url);
    const timer = setTimeout(() => reject(new Error(`${tag}: no answer`)), 15_000);
    socket.addEventListener("error", () => reject(new Error("the WebSocket failed")));
    socket.addEventListener("open", () =>
      socket.send(JSON.stringify({ _tag: "Request", id: "1", tag, payload: {}, headers: [] })),
    );
    socket.addEventListener("message", ({ data }) => {
      const frames = [JSON.parse(String(data))].flat();
      const exit = frames.find((frame) => frame._tag === "Exit" && frame.requestId === "1");
      if (!exit) return;
      clearTimeout(timer);
      socket.close();
      resolve(exit.exit);
    });
  });

const operations = (document: { paths: Record<string, Record<string, unknown>> }) =>
  Object.entries(document.paths)
    .flatMap(([route, methods]) =>
      Object.keys(methods)
        .filter((method) => method !== "parameters")
        .map((method) => `${method} ${route}`),
    )
    .sort();

const commands: Record<string, () => unknown> = {
  /** Operations that only one of T3 Code's contract and the server has. */
  contract: () =>
    Effect.promise(async () => {
      const OpenApi = await effect("http-api/OpenApi");
      const theirs = operations(OpenApi.fromApi(contract.RelayApi));
      const ours = operations(await (await fetch(`${relayUrl}/openapi.json`)).json());
      return {
        operations: theirs.length,
        missing: theirs.filter((operation) => !ours.includes(operation)),
        unknown: ours.filter((operation) => !theirs.includes(operation)),
      };
    }),
  list: () =>
    Effect.flatMap(relay.ManagedRelayClient, (service: any) =>
      service.listEnvironments({ clerkToken: session }),
    ),
  /** The account's tunnel limit, where T3 Code's apps read it. */
  limit: () =>
    Effect.map(
      Effect.flatMap(relay.ManagedRelayClient, (service: any) =>
        service.getT3ChatLink({ clerkToken: session }),
      ),
      (link: any) => link.maxTunnelsOverride ?? null,
    ),
  status: () =>
    Effect.flatMap(relay.ManagedRelayClient, (service: any) =>
      service.getEnvironmentStatus({
        clerkToken: session,
        scopes: [contract.RelayEnvironmentStatusScope],
        environmentId,
      }),
    ),
  unlink: () =>
    Effect.flatMap(relay.ManagedRelayClient, (service: any) =>
      service.unlinkEnvironment({ clerkToken: session, environmentId }),
    ),
  /** With an address and a code alone, as an app does without T3 Connect. */
  pair: () =>
    Effect.gen(function* () {
      const link = new URL(environmentId);
      const httpBaseUrl = `${link.origin}/`;
      const credential = new URLSearchParams(link.hash.slice(1)).get("token");
      const paired: any = yield* pairing.bootstrapRemoteBearerSession({ httpBaseUrl, credential });
      const url: any = yield* pairing.resolveRemoteWebSocketConnectionUrl({
        httpBaseUrl,
        wsBaseUrl: endpoints.deriveWsBaseUrl(httpBaseUrl),
        bearerToken: paired.access_token,
      });
      const socket = protocol.appendOrchestrationProtocol(url);
      const exit: any = yield* Effect.promise(() => call(socket, "server.getConfig"));
      return { answer: exit._tag, environmentId: exit.value?.environment?.environmentId };
    }),
  connect: () =>
    Effect.gen(function* () {
      const service: any = yield* authorization.RemoteEnvironmentAuthorization;
      const started = yield* Clock.currentTimeMillis;
      const connection: any = yield* service.authorizeDpop({
        expectedEnvironmentId: environmentId,
      });
      const authorized = (yield* Clock.currentTimeMillis) - started;
      const exit: any = yield* Effect.promise(() =>
        call(protocol.appendOrchestrationProtocol(connection.socketUrl), "server.getConfig"),
      );
      return {
        httpBaseUrl: connection.httpBaseUrl,
        authorizedInMs: authorized,
        answer: exit._tag,
        environmentId: exit.value?.environment?.environmentId,
      };
    }),
};

const program: any = commands[command]();
const result = await Effect.runPromise(program.pipe(Effect.provide(layer)));
console.log(JSON.stringify(result));
process.exit(0);
