# Trying encrypted connections with T3 Code on a Mac

One script plays every case with the real desktop app, a real T3 Code server as the machine and a real relay,
all on one computer. It passed on Linux on 26 December 2026. A Mac adds its keychain and real sleep. Passing
here is not a security review.

**Before anything:** the owner of the Mac has to say yes. It installs the packages T3 Code lists, into a folder
of its own. It needs no administrator password and changes no macOS security setting. If macOS asks for either,
or for access to the screen, files or the network, answer no and stop.

Building uses all cores for some minutes, and sleep pauses everything on the Mac. So check first that no
measurement or long test is running there. Leave the sleep case out until those have ended.

## What it touches

| On the Mac | What the try does |
| --- | --- |
| `~/t3-encryption-try` | Everything lives here: the checkouts, the builds and the test's data in `run` |
| Keychain | One item of its own, "T3 Code Encryption Try Safe Storage". An installed T3 Code uses another |
| An installed T3 Code, its data and its `t3code:` links | Nothing. `apart.cjs` gives the copy another home folder and name, and it can't take over links |
| Relay, server and Redis | On 127.0.0.1 only, and stopped at the end |
| Certificates | The test's own, given to its programs only. None is added to macOS |
| Shared caches | pnpm, npm, Cargo and Electron may add downloads to theirs. They stay, as after any build |

The app's own T3 Code server looks for installed agents such as Claude or Codex to list them. The try starts none.

Never start this copy with T3 Code's `start` script or by double click: the script would register it with macOS
under the installed app's name.

With `--direct=127.0.0.1:7443` the machine also takes the app without the relay (branches `sealed-direct` of T3 Code
and `claude/sealed-direct` here). Case 8 then fails, because the app no longer minds a silent relay, and the
cases after it don't run.

## Steps

1. Get the code. `find . -maxdepth 1 -name '*:*'` must print nothing first. If the folder exists already, stop
   and look at what is in it.

   ```sh
   mkdir ~/t3-encryption-try && cd ~/t3-encryption-try
   git clone --depth 1 --branch sealed-tickets https://github.com/andymac4182/t3code
   git clone --depth 1 --branch claude/sealed-tickets https://github.com/andymac4182/agentuplink
   git clone --depth 1 --branch claude/e2e-encryption https://github.com/andymac4182/agentuplink trial
   ```

   With a folder from an earlier try, bring each checkout up to date instead. `git status --short` must print
   nothing in it first, and the names of the old runs must not be used again.

   ```sh
   (cd t3code && git fetch --depth 1 origin sealed-tickets && git checkout --detach FETCH_HEAD)
   (cd agentuplink && git fetch --depth 1 origin claude/sealed-tickets && git checkout --detach FETCH_HEAD)
   (cd trial && git fetch --depth 1 origin claude/e2e-encryption && git checkout --detach FETCH_HEAD)
   ```

2. Build. Needs Node 26.15.1 as `node`, pnpm 12, Rust as agentuplink pins it, Xcode's command line tools and
   `redis-server`. If one is missing, stop and say which.

   ```sh
   (cd agentuplink && nice cargo build --release --locked -p tunnel-relay -p tunnel-exit-node)
   (cd t3code && pnpm install --frozen-lockfile && nice node_modules/.bin/vp run build:desktop)
   (cd t3code/apps/desktop && node scripts/ensure-electron-runtime.mjs)
   ```

3. Run the cases, about three minutes. A window opens and works by itself: leave it alone.

   ```sh
   redis-server --port 6412 --bind 127.0.0.1 --save "" --appendonly no --daemonize yes
   export TUNNEL_CATALOG_REDIS_URL=redis://127.0.0.1:6412/0
   node trial/experiments/e2e/mac/try.mjs t3code agentuplink run
   ```

4. Look at `run/results.txt` and `run/pictures`. Copy both out, and `run/app.log` if something failed.

5. Sleep and wake, only when the owner is there and nothing else runs on the Mac. Case 9 asks for the sleep and
   waits up to 15 minutes. Two minutes asleep is enough.

   ```sh
   node trial/experiments/e2e/mac/try.mjs t3code agentuplink run-sleep --sleep
   ```

6. Remove it all. `--clean` deletes one run's data and the keychain item, only in a folder that the try made, and
   says what is left. Then look into the folder before deleting it.

   ```sh
   node trial/experiments/e2e/mac/try.mjs --clean run
   node trial/experiments/e2e/mac/try.mjs --clean run-sleep
   redis-cli -p 6412 shutdown nosave
   security find-generic-password -s "T3 Code Encryption Try Safe Storage"   # must say it could not be found
   ls ~/t3-encryption-try      # t3code, agentuplink and trial, and nothing else
   cd ~ && rm -r ~/t3-encryption-try
   ```

## The cases

| Case | Passes when |
| --- | --- |
| 1 First link | One link from the machine adds it, the app says "Encrypted to the machine" and the machine lists one device |
| 2 The same link again | Refused as used |
| 3 Restart | The saved key can't be read in the file, the keychain has the item, and the app comes back without a link |
| 4 Removed device | The app says "This device was removed on …" |
| 5 New link | It is let in again |
| 6 Encryption required | The old way is refused and this app works |
| 7 Encryption off | The app says there is no encrypted connection, and does not go on without one |
| 8 Silent relay | The app notices and comes back after it. This stands in for a lost network |
| 9 Sleep and wake | Connected again after waking, and still 30 seconds later |
| 10 Changed key | The app stops and says "The key of … has changed" |
| 11 Installed T3 Code | Its folder and keychain item have the times they had before |

To report: `results.txt`, the versions of macOS and the commits, any question that macOS asked, and how long
it took to connect again after sleep. Not covered: a phone, AWS, distance, a signed app and a locked keychain.
