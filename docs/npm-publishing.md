# Publishing the embedding libraries to npm

Status: **nothing has been published and no release tag has been pushed.** The packages, the pack tool and the workflow below exist and are tested as far as they can be without publishing; the first run of the workflow on GitHub and the first publish are still ahead. What was read from npm's documentation on 2026-12-11, and what could not be confirmed, is marked.

Two packages, one per addon, each carrying its prebuilt libraries (no per-platform packages, no install script, no dependencies):

| Package | Source | Prebuilds |
|---|---|---|
| `@agentuplink/relay-napi` | `crates/relay-napi` | `darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64` |
| `@agentuplink/client-napi` | `crates/client-napi` | the same four, and `win32-x64` |

The command-line tools a relay is provisioned with (`tunnel-relay`, `tunnel-authority`) are not in these packages; they come from the GitHub release archives. The release workflow builds a Linux arm64 archive to go with the `linux-arm64` prebuild (task row E1-77), published from the first release cut after that change; both Linux archives are built against the same glibc 2.28 as these libraries from task row E1-81's change on ([embedding-guide.md section 3.1](embedding-guide.md#31-what-must-exist-before-embeddedrelaystart-can-succeed)).

Layout of a published package:

```text
index.js  index.d.ts  package.json  README.md  LICENSE
prebuilds/<platform>-<arch>/<name>.node
```

How a package finds its library, and the errors it throws when it cannot, are in [embedding.md](embedding.md#building-and-loading).

## What exists

| Piece | What it does |
|---|---|
| `scripts/napi-pack.cjs` | Stages a clean directory, runs `npm pack`, and refuses a tarball that is not exactly the layout above. Refuses an unsupported platform, a `package.json` version that is not the Cargo workspace version, and a library that is not an object file of the platform it is named for |
| `scripts/napi-smoke.cjs` | Checks an installed package: exports, version, that the mapped library is the package's own prebuild, and one call answered by native code |
| `scripts/napi-install.cjs` | Verifies a local tarball (layout, matched version, object target and optional `SHA256SUMS` entry), records it in a consuming lockfile and proves a clean `npm ci --ignore-scripts` without changing the manifest's exact addon version |
| `scripts/napi-loader.test.cjs`, `scripts/napi-pack.test.cjs`, `scripts/napi-install.test.cjs` | `node --test`, synthetic native headers for pack/install tests; no Rust build or registry package is required |
| `.github/workflows/napi.yml` | Builds every prebuild, packs, smoke-tests each platform, runs the sample gates, and publishes for a `napi-v*` tag only |

## One-time setup, before the first publish

These are the owner's to do: each needs an npm or GitHub account action.

### 1. npm account

- An npm account with two-factor authentication enabled (a security key or an authenticator app). Publishing settings below assume it.

### 2. The `@agentuplink` scope

The package names use the scope `@agentuplink`. A scope belongs to an npm user or organisation of that name.

- Create the organisation `agentuplink` at <https://www.npmjs.com/org/create> (the free plan covers public packages), or own the user name `agentuplink`.
- **Not confirmed:** whether the name `agentuplink` is free on npm. On 2026-12-11 neither package existed on the registry (`npm view` answered 404 for both), which says nothing about the organisation name.

If the scope has to be something else, rename in one commit:

| Where | What |
|---|---|
| `crates/relay-napi/package.json`, `crates/client-napi/package.json` | `name` |
| `crates/relay-napi/index.js`, `crates/client-napi/index.js` | the package name in the loader's error messages |
| `scripts/napi-pack.cjs` | the `@agentuplink/` check and the tarball file name (`agentuplink-<name>-<version>.tgz` is npm's name for the scope) |
| `scripts/napi-smoke.cjs`, `scripts/napi-loader.test.cjs`, `scripts/napi-pack.test.cjs` | the package names they require and assert |
| `.github/workflows/napi.yml` | tarball file names and `@agentuplink/` in `pack`, `smoke`, `release-checks`, `publish` |
| `crates/tunnel-test-harness/src/node_addon.rs`, `crates/relay-napi/test/support/addon.js` | the `node_modules/@agentuplink/...` test layout |
| `crates/*/README.md`, `docs/embedding.md`, `docs/embedding-guide.md`, `examples/node-server`, `examples/electron-app`, `tests/electron-host` | every `require('@agentuplink/...')` and install line |

`git grep -n '@agentuplink\|agentuplink-relay-napi\|agentuplink-client-napi'` lists them all.

### 3. The GitHub environment `npm`

The `publish` job runs in a GitHub environment named `npm`. Create it **before** the first tag: GitHub creates a missing environment by itself, with no protection, the first time a job names it.

- Repository **Settings → Environments → New environment**, name `npm` (exact, lower case).
- **Required reviewers:** add yourself. Leave "Prevent self-review" off if you are the only maintainer, or you cannot approve your own tag.
- **Deployment branches and tags:** "Selected branches and tags", add a **tag** rule `napi-v*`.

The workflow's `release-checks` job reads the environment through the GitHub API and fails, before anyone is asked to approve, unless it has at least one required reviewer.

### 4. Trusted publishing on npm

The workflow has no npm token. It authenticates with npm trusted publishing: npm accepts the short-lived OIDC identity GitHub gives the `publish` job. From npm's documentation (<https://docs.npmjs.com/trusted-publishers>):

- It needs npm 11.5.1 or later and Node 22.14.0 or later. The job installs Node 24 and fails if its npm is older than 11.5.1.
- It works on GitHub-hosted runners only.
- Provenance is attached automatically for a public package published from a public repository. The job passes `--provenance` as well, and `package.json` sets `publishConfig.provenance`.
- `repository.url` in `package.json` must match the GitHub repository exactly. Both packages name `git+https://github.com/andymac4182/agentuplink.git`.
- A new trusted publisher configuration must complete its first successful publish within 2 days, or it expires and cannot be used or edited: configure it when you are ready to publish, not weeks ahead.

For **each** of the two packages, on npmjs.com open the package's **Settings → Trusted publisher → GitHub Actions** and enter, exactly (every field is case-sensitive):

| Field | Value |
|---|---|
| Organization or user | `andymac4182` |
| Repository | `agentuplink` |
| Workflow filename | `napi.yml` (the file name only, not the path) |
| Environment name | `npm` |
| Allowed actions | allow `npm publish` (the workflow publishes directly; see the staged alternative below) |

Then, in each package's **Settings → Publishing access**, choose "Require two-factor authentication and disallow tokens", as npm recommends once a trusted publisher is in place. Trusted publishing keeps working; long-lived tokens stop.

### 5. The first publish: the package must exist first

A trusted publisher is configured on a package's settings page, so the package has to exist before step 4 can be done. npm's trusted-publisher page does not describe a way to pre-register a publisher for a package that does not exist, and third-party write-ups say there is none. **This could not be confirmed from npm's own documentation**; check when you get there. The options, in order of preference:

1. **Publish the first version by hand, from the workflow's tarballs.** Run the workflow with `workflow_dispatch` on the commit to release, download the `napi-tarballs` artifact, check it against its `SHA256SUMS`, and on your machine, logged in to npm with 2FA:

   ```sh
   npm publish --access public ./agentuplink-relay-napi-0.1.0.tgz
   npm publish --access public ./agentuplink-client-napi-0.1.0.tgz
   ```

   These two versions have no provenance attestation (provenance comes only from a supported CI system). Then do step 4 for both packages; every later version goes through the tag. `publishConfig.provenance` is `true` in the packages: if npm refuses a local publish for that reason, add `--provenance=false`. **Not tried.**

2. **Staged publishing.** GitHub's changelog of 2026-10-02 says `npm stage publish` can create a new package, whose first version then waits for a maintainer to promote it. That would let even the first version come from CI, but it needs a credential for the staging step (a granular, stage-only token, since no trusted publisher exists yet), which this workflow deliberately does not have. Not used here, and not tried.

Do not publish a placeholder version by hand under the real version number: npm never lets a version number be reused, even after it is unpublished.

## Cutting a release

1. **Bump the version** in three places, to the same value, in one commit on `main`:

   | File | Field |
   |---|---|
   | `Cargo.toml` | `[workspace.package] version` (then `cargo build --locked` fails until `Cargo.lock` is updated: run `cargo update --workspace` and commit the lock) |
   | `crates/relay-napi/package.json` | `version` |
   | `crates/client-napi/package.json` | `version` |

   The Cargo version is the version of the whole workspace, so this also renames the next development release of the executables. The libraries report it (`ADDON_VERSION`), and each package refuses to load a library of another version, so the three cannot drift apart unnoticed: `scripts/napi-pack.cjs` refuses to pack, and `scripts/napi-pack.test.cjs` fails, when they differ.

   Before 1.0, a breaking change to the API or to the configuration bumps the minor version; anything else bumps the patch.

2. **Wait for `napi packages` to pass on that commit** on `main` (it runs when the addons, the samples, the pack tool, the workflow, `Cargo.toml` or `Cargo.lock` change; otherwise start it with `workflow_dispatch`; it also runs weekly on `main`, Sundays 16:23 UTC, because a change to the core crates alone does not start it).

3. **Tag the commit and push the tag.** The tag is `napi-v` followed by the version, nothing else:

   ```sh
   git tag napi-v0.1.0 <commit on main>
   git push origin napi-v0.1.0
   ```

4. The tag's run builds everything again from the tagged commit, then `release-checks` requires: the tag equals both `package.json` versions and the Cargo version; the tagged commit is on `main`; both tarballs hold every supported prebuild and match their checksums; the sample gates ran; the `npm` environment has a required reviewer.

5. **Approve the `publish` job** in the run's page (GitHub asks the `npm` environment's reviewers). It publishes `relay-napi`, then `client-napi`, with `npm publish --provenance --access public`. A version with a prerelease part (`0.2.0-rc.1`) is published under the dist-tag `next`, not `latest`.

If the second publish fails after the first succeeded, fix the cause and re-run the `publish` job: a package whose version is already on the registry is skipped.

## Dry runs

- **The whole pipeline without publishing:** Actions → `napi packages` → "Run workflow" (`workflow_dispatch`) on any branch. It builds, packs, smoke-tests and runs the samples; `release-checks` and `publish` are skipped for anything that is not a pushed `napi-v*` tag. The `pack` job also runs `npm publish --dry-run` on both tarballs and uploads them as the `napi-tarballs` artifact with a `SHA256SUMS` file.
- **Locally**, on one platform:

  ```sh
  if [ "$(uname -s)" = Darwin ]; then export CARGO_PROFILE_RELEASE_STRIP=none; fi
  cargo +1.100.1 build --locked --release -p relay-napi -p client-napi
  node scripts/napi-pack.cjs --package client-napi \
       --prebuild darwin-arm64=target/release/libclient_napi.dylib --out dist
  npm publish --dry-run --access public ./dist/agentuplink-client-napi-0.1.0.tgz
  ```

  `npm publish --dry-run` lists what would be sent and sends nothing; it needs no login. A tarball packed this way holds one platform only: never publish it. Only the workflow's tarballs hold every prebuild.
- **Install a tarball in a consumer:** `node <repo>/scripts/napi-install.cjs --project . --client-tarball ./agentuplink-client-napi-0.1.0.tgz --checksums ./SHA256SUMS`. The command copies the verified archive to `vendor/agentuplink-napi/`, binds it in `package-lock.json`, preserves the exact package version in `package.json`, and runs a clean `npm ci --ignore-scripts`; omit `--checksums` only for a tarball made locally. Then run `node <repo>/scripts/napi-smoke.cjs 0.1.0 client-napi`.

## Taking a version back

- **Deprecate, do not unpublish**, in almost every case. The version stays installable for those who pinned it, and everyone who installs it sees the message:

  ```sh
  npm deprecate @agentuplink/client-napi@0.1.0 "0.1.0 has <fault>; use 0.1.1"
  npm deprecate @agentuplink/client-napi@0.1.0 ""        # withdraws the deprecation
  ```

  Then release a fixed version. Deprecating and unpublishing are done from your own npm login with 2FA; the workflow cannot do either.
- **Unpublish** only for something that must not stay public (a secret in a tarball). npm's policy (<https://docs.npmjs.com/policies/unpublish>, **not re-read for this document**: check it before relying on the numbers) has allowed a version to be unpublished freely within 72 hours of publication, and later only under conditions that a package with dependents will not meet.

  ```sh
  npm unpublish @agentuplink/client-napi@0.1.0
  ```

  A version number that was published can never be published again, unpublished or not: the fix is always a new version. If a secret was published, unpublishing does not undo the disclosure: revoke it.
- **Move `latest` back** to the previous good version while a fix is prepared: `npm dist-tag add @agentuplink/client-napi@0.1.0 latest`.

## What the workflow builds, and what is not covered

- **Linux** libraries are built inside the `manylinux_2_28` image (AlmaLinux 8, glibc 2.28), pinned by digest, with the runner's Rust toolchain mounted in. The job then reads the imported symbol versions (`objdump -T`) and the `NEEDED` list (`readelf -d`) and fails above glibc 2.28 or on any library outside glibc's own and `libgcc_s`. The check first proves it can fail, on the runner's own `ls`.
- **macOS** libraries are built unstripped (`CARGO_PROFILE_RELEASE_STRIP=none`; [embedding.md](embedding.md#building-and-loading) has the reason). They are not code-signed or notarised; an application that ships them signs them with its own identity.
- **Windows** has the client only, linked with the static C runtime (`.cargo/config.toml`). It is not Authenticode-signed.
- The `smoke` job installs the applicable tarballs into an empty project with `--ignore-scripts` on each of the five platforms under Node 20 and Node 24. It checks the Node major, loads the installed native libraries and calls `createDeviceCsr` on that runtime. On Windows it also requires `npm install` of the relay package to be refused (`EBADPLATFORM`), and on Linux x64 it requires a real musl Node (Alpine) to get `UNSUPPORTED_PLATFORM`.

The native client generates ML-DSA-65 credentials using AWS-LC. Node 20’s own crypto library cannot decode them. The [smoke check](../scripts/napi-smoke.cjs) pipes its synthetic private key to a [Node 24 verifier](../scripts/napi-test-support/check-generated-key.cjs) that checks the algorithm and signs and verifies a fresh challenge. The verifier receives no production credentials. When running the smoke check under Node 20 locally, set `NAPI_SMOKE_KEY_CHECK_NODE` to the absolute path of a Node 24 executable with [ML-DSA signing support](https://nodejs.org/docs/latest-v24.x/api/crypto.html#cryptosignalgorithm-data-key-callback). This is a test-only dependency.

Not covered: a system that really has glibc 2.28 (the floor is measured from the symbols, not by loading on RHEL 8); musl, Windows on arm64 and any other platform (refused at load); `npm install` through a registry rather than from a tarball, until the first publish.
