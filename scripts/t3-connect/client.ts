// T3 Code's own client library against T3 Connect: what its web,
// desktop and mobile apps run once the user is signed in.  `verify.mjs`
// starts it; it prints one JSON value.  With `stay` it is an app that stays
// open, for `accept.mjs`.
import { webcrypto } from "node:crypto";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import * as readline from "node:readline";
import { pathToFileURL } from "node:url";

const [, , t3code, command, relayUrl, session, accountId, environmentId] = process.argv;
const runtime = path.join(t3code, "packages/client-runtime");
const require = createRequire(path.join(runtime, "package.json"));
const load = (file: string) => import(pathToFileURL(file).href);
const effect = (name: string) => load(require.resolve(`effect/${name}`));
const source = (file: string) => load(path.join(runtime, "src", file));

const [Effect, Layer, Option, Clock, Redacted, FetchHttpClient, Digest, SecureRandom] = await Promise.all([
  effect("Effect"),
  effect("Layer"),
  effect("Option"),
  effect("Clock"),
  effect("Redacted"),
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
  history,
  media,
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
  source("state/threadHistoryHttp.ts"),
  source("state/deviceHubAccess.ts"),
]);
const contract = await load(path.join(t3code, "packages/contracts/src/relay.ts"));

// `managed.mjs` names a file: a phone that keeps its key between runs, and the
// settings an MDM sent it.
const phoneFile = process.env.T3_CONNECT_CHECK_PHONE;
const phone = phoneFile ? JSON.parse(fs.readFileSync(phoneFile, "utf8")) : null;
const managed = phone && (await source("managedAppConfig.ts"));
const settings = managed?.readManagedAppConfig(phone.settings);
const managedServer = managed?.managedConnectServer(settings);

/** Whether this stands for the app of a phone. */
const mobile = phone || process.env.T3_CONNECT_CHECK_APP === "mobile";

const algorithm = { name: "ECDSA", namedCurve: "P-256" } as const;
const usages = ["sign", "verify"] as const;
if (phone && !phone.key) {
  const made = await webcrypto.subtle.generateKey(algorithm, true, usages);
  phone.key = await webcrypto.subtle.exportKey("jwk", made.privateKey);
  fs.writeFileSync(phoneFile, JSON.stringify(phone), { mode: 0o600 });
}
const privateKey = phone
  ? await webcrypto.subtle.importKey("jwk", phone.key, algorithm, true, ["sign"])
  : (await webcrypto.subtle.generateKey(algorithm, true, usages)).privateKey;
const { kty, crv, x, y } = await webcrypto.subtle.exportKey("jwk", privateKey);
const signer = proof.layerSigner({
  keyStore: "indexed-db",
  loadOrCreateKey: Effect.succeed({
    publicJwk: { kty, crv, x, y },
    sign: (input: Uint8Array) =>
      Effect.promise(async () => {
        const hash = { name: "ECDSA", hash: "SHA-256" };
        return new Uint8Array(await webcrypto.subtle.sign(hash, privateKey, input));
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
    metadata: mobile
      ? { label: "Phone", deviceType: "mobile", os: "ios", surface: "mobile" }
      : { label: "Check", deviceType: "desktop", os: "linux", surface: "web" },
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
    Layer.provideMerge(
      relay.layer({
        relayUrl,
        clientId: phone ? contract.RelayMobileClientId : contract.RelayWebClientId,
        deviceEnrollmentToken: () =>
          managed ? managed.deviceEnrollmentToken(settings, relayUrl) : null,
      }),
    ),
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

type Line = {
  id?: number;
  tag?: string;
  payload?: unknown;
  /** The number of a subscription that ends. */
  stop?: number;
  /** Send so many bytes to `url`. */
  upload?: number;
  url?: string;
  /** Read a thread back to its beginning, a page at a time from `cursor`. */
  history?: string;
  cursor?: string;
  /** Ask a web server on the machine, at this port of its loopback, for `path`. */
  preview?: number;
  path?: string;
};

/**
 * One HTTP request through T3 Code's preview tunnel, which carries what a
 * browser says to a port of the machine as the bytes of a WebSocket.
 */
const visit = async (tunnel: string, port: number, path: string) => {
  const url = new URL(tunnel);
  url.searchParams.set("port", String(port));
  const socket = new WebSocket(url);
  socket.binaryType = "arraybuffer";
  const received: Buffer[] = [];
  await new Promise<void>((resolve, reject) => {
    socket.addEventListener("error", () => reject(new Error("the tunnel did not open")));
    socket.addEventListener("close", () => resolve());
    socket.addEventListener("message", ({ data }) => received.push(Buffer.from(data)));
    socket.addEventListener("open", () =>
      socket.send(Buffer.from(`GET ${path} HTTP/1.1\r\nhost: localhost:${port}\r\nconnection: close\r\n\r\n`)),
    );
  });
  const answer = Buffer.concat(received);
  const body = answer.subarray(answer.indexOf("\r\n\r\n") + 4);
  const digest = Buffer.from(await webcrypto.subtle.digest("SHA-256", body)).toString("hex");
  return { status: Number(answer.toString("latin1", 9, 12)), bytes: body.length, digest };
};

/**
 * An app that stays open.  Every line on stdin is a call, and every answer,
 * and every value of a subscription, is a line on stdout.  It ends when the
 * connection does, or when stdin closes.
 */
const stay = async (
  url: string,
  httpBaseUrl: string,
  page: (threadId: string, cursor: string) => Promise<any>,
  ticket: () => Promise<string>,
) => {
  const say = (value: unknown) => fs.writeSync(1, `${JSON.stringify(value)}\n`);
  const socket = new WebSocket(url);
  const ended = new Promise<void>((resolve) => {
    socket.addEventListener("close", ({ code, reason }) => {
      say({ closed: code, reason });
      resolve();
    });
  });
  await new Promise<void>((resolve, reject) => {
    socket.addEventListener("open", () => resolve());
    socket.addEventListener("error", () => reject(new Error("the WebSocket failed")));
  });
  const send = (frame: unknown) => socket.send(JSON.stringify(frame));
  socket.addEventListener("message", ({ data }) => {
    for (const frame of [JSON.parse(String(data))].flat()) {
      if (frame._tag === "Chunk") {
        for (const value of frame.values) say({ id: Number(frame.requestId), value });
        send({ _tag: "Ack", requestId: frame.requestId });
      } else if (frame._tag === "Exit") {
        const { _tag, value, cause } = frame.exit;
        say({ id: Number(frame.requestId), ..._tag === "Success" ? { ok: value ?? null } : { failed: cause } });
      } else if (frame._tag !== "Pong") say(frame);
    }
  });
  const alive = setInterval(() => send({ _tag: "Ping" }), 5_000);
  say({ open: true });
  const lines = readline.createInterface({ input: process.stdin });
  lines.on("line", (text: string) => {
    const { id, tag, payload, stop, upload, url: target, history, cursor, ...rest }: Line = JSON.parse(text);
    if (stop !== undefined) send({ _tag: "Interrupt", requestId: String(stop) });
    else if (upload !== undefined) {
      const body = new Uint8Array(upload).map((_, index) => index * 31 + (index >> 12));
      fetch(new URL(target!, httpBaseUrl), {
        method: "POST",
        body,
        headers: { "content-type": "application/octet-stream" },
      }).then(
        async (response) => say({ id, status: response.status, body: await response.text() }),
        (error) => say({ id, failed: String(error.cause ?? error) }),
      );
    } else if (history !== undefined) {
      (async () => {
        for (let next = cursor; next; ) {
          const { items, messages, nextCursor } = await page(history, next);
          say({ id, value: { items, messages } });
          next = nextCursor;
        }
        say({ id, ok: null });
      })().catch((error) => say({ id, failed: String(error.stack ?? error) }));
    } else if (rest.preview !== undefined) {
      (async () => {
        const tunnel = new URL("/api/preview/tunnel", httpBaseUrl.replace(/^http/, "ws"));
        tunnel.searchParams.set("wsTicket", await ticket());
        say({ id, ok: await visit(tunnel.href, rest.preview!, rest.path ?? "/") });
      })().catch((error) => say({ id, failed: String(error.stack ?? error) }));
    } else send({ _tag: "Request", id: String(id), tag, payload: payload ?? {}, headers: [] });
  });
  lines.on("close", () => socket.close(1000));
  await ended;
  clearInterval(alive);
};

type Operation = { tags?: string[] };
/** The contract's: the sign-in is the server's own. */
const operations = (document: { paths: Record<string, Record<string, Operation>> }) =>
  Object.entries(document.paths)
    .flatMap(([route, methods]) =>
      Object.entries(methods)
        .filter(([, { tags }]) => !tags?.includes("signIn"))
        .map(([method]) => `${method} ${route}`),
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
  stay: () =>
    Effect.gen(function* () {
      const service: any = yield* authorization.RemoteEnvironmentAuthorization;
      const signer = Option.some(yield* relay.ManagedRelayDpopSigner);
      const target = { _tag: "RelayConnectionTarget", environmentId };
      const prepared = yield* service.authorizeDpop({ expectedEnvironmentId: environmentId });
      const context = yield* Effect.context();
      const page = (threadId: string, cursor: string) =>
        Effect.runPromiseWith(context)(
          history.fetchEnvironmentThreadHistoryPage({
            prepared: { ...prepared, target },
            threadId,
            cursor,
            signer,
            remoteAuthorization: Option.some(service),
            deferTurns: false,
          }),
        );
      const ticket = () =>
        Effect.runPromiseWith(context)(
          Effect.map(media.mintMediaTicket({ ...prepared, target }), (minted: any) =>
            Redacted.value(minted.ticket),
          ),
        );
      const url = protocol.appendOrchestrationProtocol(prepared.socketUrl);
      yield* Effect.promise(() => stay(url, prepared.httpBaseUrl, page, ticket));
      return { ended: true };
    }),
  /**
   * What T3 Code's web, desktop and mobile apps keep open for a machine: their
   * own supervisor, which notices a loss and connects again.  It prints each
   * state with the words that the apps show for it, and what a person who
   * keeps working gets: a request over the session and one over HTTP four
   * times a second, and the lines that a terminal shows.
   */
  session: () =>
    Effect.gen(function* () {
      const [Stream, SubscriptionRef, Socket] = yield* Effect.promise(() =>
        Promise.all([effect("Stream"), effect("SubscriptionRef"), effect("socket/Socket")]),
      );
      const [supervisors, drivers, resolvers, sessions, profiles, model, presentation, connectivity, wakeups] =
        yield* Effect.promise(() =>
          Promise.all(
            ["supervisor", "driver", "resolver", "../rpc/session", "profileStore", "model", "presentation", "connectivity", "wakeups"]
              .map((name) => source(`connection/${name}.ts`)),
          ),
        );
      const say = (value: object) => fs.writeSync(1, `${JSON.stringify({ at: Date.now(), ...value })}\n`);
      const options = {
        ...{ sparseSettings: true, usageLimitSources: true, hostPressure: true, usageLimitsCommand: true },
        ...{ providerCatalogsOnDemand: true, providerCatalogDigests: true, providerStatusDeltas: true },
        ...{ modelCapabilityProfiles: true, pingInterval: "10 seconds" },
        ...(mobile ? { omitKeybindings: true } : { keybindingsOverridesOnly: true }),
      };
      const nothing = { get: () => Effect.succeedNone, put: () => Effect.void, remove: () => Effect.void };
      const never = () => Effect.die(new Error("this check has no such machine"));
      const driver = drivers.layer.pipe(
        Layer.provide(Layer.mergeAll(resolvers.layer, sessions.layer(options))),
        Layer.provide(
          Layer.mergeAll(
            Socket.layerWebSocketConstructorGlobal,
            Layer.succeed(profiles.ConnectionProfileStore, nothing),
            Layer.succeed(capabilities.PrimaryEnvironmentAuth, { bearerToken: Effect.succeedNone }),
            Layer.succeed(capabilities.SshEnvironmentGateway, { provision: never, prepare: never, disconnect: never }),
          ),
        ),
      );
      const around = Layer.mergeAll(
        driver,
        connectivity.layer({ status: Effect.succeed("online"), changes: Stream.never }),
        wakeups.layer({ changes: Stream.never }),
      );
      const target = new model.RelayConnectionTarget({ environmentId, label: "The machine" });
      const supervisor: any = yield* supervisors
        .make({ target, profile: Option.none(), enabled: true }, { initiallyDesired: true })
        .pipe(Effect.provide(around));
      yield* SubscriptionRef.changes(supervisor.state).pipe(
        Stream.runForEach((state: any) =>
          Effect.sync(() => {
            const shown = presentation.presentConnectionState(state);
            const { reason, httpStatus } = state.lastFailure ?? {};
            const retry = state.retryAt === null ? undefined : state.retryAt - Date.now();
            const text = presentation.connectionStatusText(shown);
            say({ phase: shown.phase, stage: state.stage, attempt: state.attempt, text, reason, httpStatus, retry });
          }),
        ),
        Effect.forkScoped,
      );
      const live = Effect.map(SubscriptionRef.get(supervisor.session), Option.getOrUndefined);
      yield* SubscriptionRef.changes(supervisor.session).pipe(
        Stream.switchMap((session: any) =>
          Option.isNone(session)
            ? Stream.empty
            : session.value.client["terminal.attach"]({ threadId: "accept", terminalId: "counter" }).pipe(
                Stream.catchCause(() => Stream.empty),
              ),
        ),
        Stream.runForEach((value: unknown) =>
          Effect.sync(() => {
            const counted = [...JSON.stringify(value).matchAll(/count-(\d+)-/g)].map(([, line]) => Number(line));
            if (counted.length > 0) say({ line: Math.max(...counted) });
          }),
        ),
        Effect.forkScoped,
      );
      const page = `${process.env.T3_CONNECT_CHECK_ENDPOINT}.well-known/t3/environment`;
      const ask = (name: string, request: Promise<string>) => {
        const asked = Date.now();
        request.then(
          (answer) => say({ [name]: answer, asked }),
          (error) => say({ [name]: String(error?.cause?.code ?? error?._tag ?? error), asked }),
        );
      };
      for (;;) {
        ask("page", fetch(page, { signal: AbortSignal.timeout(20_000) }).then(async (answer) => {
          await answer.arrayBuffer();
          return String(answer.status);
        }));
        const session: any = yield* live;
        if (session === undefined) say({ request: "no session", asked: Date.now() });
        else ask("request", Effect.runPromise(session.client["server.probe"]({}).pipe(Effect.as("200"))));
        yield* Effect.sleep("250 millis");
      }
    }).pipe(Effect.scoped),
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

const errors = await source("errors/index.ts");
if (phone || command === "stay" || command === "session") {
  // The app does this before its first screen, and an error's message needs it.
  await (await load(require.resolve("gt-i18n"))).initializeGT({ defaultLocale: "en" });
}
const answer = (result: unknown): never => {
  console.log(JSON.stringify(result));
  process.exit(0);
};
if (settings?.status === "invalid") {
  answer({ refused: errors.resolveMarkedText(managed.managedConfigProblem(settings)) });
}
if (managedServer !== undefined && managedServer !== null && managedServer !== relayUrl) {
  answer({ refused: `This phone may only use ${managedServer}.` });
}
const denial = managed?.managedPairingDenial(settings);
if (command === "pair" && denial) answer({ refused: errors.resolveMarkedText(denial) });

const program: any = commands[command]();
const run = Effect.runPromise(program.pipe(Effect.provide(layer)));
// A phone answers with the words its app would show.
answer(await (phone ? run.catch((error) => ({ refused: errors.errorDisplayMessage(error) })) : run));
