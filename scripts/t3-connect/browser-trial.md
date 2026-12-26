# The cloud machine screens in a real browser, on a Mac

**What is tried:** agentuplink `b7185b13` (main) with T3 Code's web app of the fork's `cloud-machines` branch, `3a5f5b5b`.
Everything listens on 127.0.0.1, uses made-up keys only and touches no server of ours, no GitHub repository and no installed T3 Code.

**Tried on Linux with the same files:** all three parts pass there against this server, clicked by a test in a stand-in
browser, with a real T3 Code in the machine image. **New on the Mac:** Chrome itself, and Docker Desktop's network
(`host.docker.internal`). If step 5 hangs at "Starting", that network is the first place to look: `docker logs` of the machine.

## Space: about 5 GB, 3 GB of it once the build folder is gone

| What | On disk |
| --- | --- |
| The relay alone, debug build, in a build folder of its own | 1.3 GB, then a 125 MB program (plus up to 0.5 GB of crates if Cargo has none yet) |
| Machine image: `node:24-trixie` 1.8 GB, T3 Code 0.5 GB, connector | 2.6 GB (nothing for the base if it is there) |
| Web app, built in a T3 Code checkout that has its packages already | 0.2 GB (a new checkout with its packages would be 6 to 7 GB) |
| The rest of agentuplink | none |

Please don't start with under 8 GB free.

## Build (for Apple silicon)

```sh
T=$(mktemp -d ~/cloud-machine-trial.XXXX); cd $T        # everything goes here
A=path/to/your/agentuplink                              # the clone that is there
git -C $A fetch origin claude/machine-browser-trial
git -C $A worktree add --detach $T/src FETCH_HEAD       # main b7185b13 and these two files

# 1. The relay, and nothing else
cd $T/src && CARGO_TARGET_DIR=$T/build CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 \
  cargo build --locked -p tunnel-relay --bin tunnel-relay
mkdir $T/bin && cp $T/build/debug/tunnel-relay $T/bin/ && rm -rf ${T:?}/build
(cd packages/machine-manager && npm ci --omit=dev --ignore-scripts)     # one package, a few MB
```

2. **The web app**, in a checkout of the fork that has its packages and is at `cloud-machines` `3a5f5b5b`, with no other work in it:

```sh
cd apps/web && VITE_HOSTED_APP_CHANNEL=nightly T3CODE_WEB_SOURCEMAP=false ../../node_modules/.bin/vp build --outDir $T/web
```

3. **One machine image.** If the image of the trial on December 26 is still there (T3 Code from the fork, for Linux on ARM), put
   the newer files on it. That adds a few MB, and nothing is downloaded but the connector:

```sh
mkdir $T/image && cd $T/image
cp $T/src/packages/machine-manager/machine/{Dockerfile,start.mjs,access.mjs,setup.mjs} .
#   bin/tunnel-exit-node from agentuplink's release v0.1.0-main.51887027534.fd4de2bdaca8, file
#   ...-aarch64-unknown-linux-gnu.tar.gz, sha256 46a62f14b5631d6c56ed30cf1ab63729e8a9a1d328da7d8c49a122afacb0fa8f
docker run --rm --entrypoint sh OLD-IMAGE -c 'tar -C /opt/t3 -cf - .' | (mkdir t3 && tar -C t3 -xf -)
docker build --target machine -t agentuplink-browser-trial . && rm -rf ${T:?}/image
```

   With no such image, `t3/` has to be a Linux build of T3 Code from the fork, unpacked. Ours isn't public, so ask for it.

## Start

```sh
redis-server --port 56379 --bind 127.0.0.1 --save "" --appendonly no    # its own, in a terminal of its own
cd $T/src && RELAY=$T/bin WEB=$T/web IMAGE=agentuplink-browser-trial \
  REDIS_URL=redis://127.0.0.1:56379 node scripts/t3-connect/browser-trial.mjs     # Node 24
```

It starts one relay, the machine manager and a small web server on port 3999, and prints a Chrome command. That command uses
a new, empty Chrome profile, and tells it alone about the test's names and certificate. No setting of the Mac changes. The
address ends in `/start`, which signs the page in as the test's admin and opens Settings, Connections.

## Part 1: the admin's screens

| Do | Right when |
| --- | --- |
| 1. Look at the page | "Cloud machines for your team" is there with "Connect a cloud provider first", and there is no **New machine** |
| 2. Cloud provider: Set up, Docker, Save | "Docker: Connected" |
| 3. Machines and limits: image `agentuplink-browser-trial`, repositories `https://github.com/example/app.git` and `example/*` on two lines, 12.50 US dollars a month. First put `x` in "Running machines per person", then `3`, then Save | Save can't be pressed with the `x`; after Save, **New machine** appears |
| 4. Anthropic key: `sk-wrong-000000000000`, Save, then `sk-pretend-key-1234`, Save. GitHub App: both values from `http://localhost:3999/pretend-github` | The wrong key is refused in plain words; the right one shows only "ends in 1234", also after a reload; GitHub says machines can fetch and push. Neither key is anywhere on the page |

## Part 2: a person's machine

| Do | Right when |
| --- | --- |
| 5. New machine: press Less beside Memory once, repository `example/app`, Start machine | The text under the inputs changes with the press; the machine is on the list as starting, then can be opened (a few seconds here) |
| 6. Press **Open** as soon as it is there | It says connecting, then "Connected". Once: no error in between |
| 7. Wait for the question | It shows exactly `sh setup.sh`; nothing has run before the yes. Press Run: "Running" after about 3 s |
| 8. Actions, Close on this device; then Pause, then Resume | Closed, "Paused", running again, each without a reload |
| 9. `curl -X POST --data 'echo hello > /workspace/app/notes.txt' localhost:3999/run`, then Actions, Delete… and confirm | It says "app: 1 file not committed" and asks again. Cancel keeps the machine; Delete… and both yeses remove it |

## Part 3: settings from before sizes had prices

| Do | Right when |
| --- | --- |
| 10. With the page open: `curl -X POST localhost:3999/old-settings`, then New machine, `example/app`, Start machine | The dialog says "Nobody can start a new cloud machine right now. An admin has to open Machines and limits…" |
| 11. Cancel, reload | The same sentence is on the page, New machine can't be pressed, and the admin's row says to open it and press Save |
| 12. Machines and limits: look, then only Save | It shows "standard: 2 CPU, 4 GB memory"; after Save the sentence is gone and New machine works |

**Pictures, please:** steps 4 (after both keys), 5 (the dialog), 7, 9 (what would be lost) and 11, light and dark for one of
them, and one with the window as narrow as a phone. Look for text that is cut off or runs over. The key and GitHub fields
hold made-up values only.

**Report:** each step's number with yes, or what it showed instead; the browser console's errors; how long step 5 took.
Change nothing in either repository: faults come back to the cloud machines thread.

## Remove afterwards

1. Ctrl+C in the server's terminal: it deletes its machines, their disks and its own files. It must say "Stopped, and its machines are gone."
2. Stop that `redis-server` (port 56379 only), and close that Chrome window. Its profile is the folder that `mktemp` made: delete it.
3. `docker ps -a` shows no container left of `agentuplink-browser-trial`; then `docker rmi agentuplink-browser-trial`. Leave `node:24-trixie` if it was there before.
4. `git -C $A worktree remove --force $T/src`, then delete the `cloud-machine-trial.…` folder.
   Nothing else is stopped or deleted: other containers, Redis servers and builds on the Mac aren't part of this.
