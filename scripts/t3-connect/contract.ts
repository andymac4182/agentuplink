// The OpenAPI document of T3 Code's own contract, without what this server
// leaves to others.  `verify.mjs` compares it with the copy the relay serves.
// After a change of the contract, with the commit that t3-code.yml pins:
//
//   node scripts/t3-connect/contract.ts T3CODE_CHECKOUT \
//     > crates/t3-connect/src/contract.openapi.json
import { createRequire } from "node:module";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

/** The push gateway's alone (docs/encrypted-push.md). */
const ELSEWHERE = ["/v1/sealed-push/addresses", "/v1/sealed-push/addresses/cancel"];

const t3code = path.resolve(process.argv[2]);
const load = (file: string) => import(pathToFileURL(file).href);
const require = createRequire(path.join(t3code, "packages/client-runtime/package.json"));
const OpenApi = await load(require.resolve("effect/http-api/OpenApi"));
const { RelayApi } = await load(path.join(t3code, "packages/contracts/src/relay.ts"));

const document = structuredClone(OpenApi.fromApi(RelayApi));
for (const route of ELSEWHERE) delete document.paths[route];
process.stdout.write(`${JSON.stringify(document, null, 1)}\n`);
