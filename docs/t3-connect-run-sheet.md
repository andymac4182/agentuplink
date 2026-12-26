# T3 Connect: the seven lines that need you and your devices

A script cannot show these lines of [the acceptance list](t3-connect-acceptance.md).
About 40 minutes with a Mac and a phone, then a day in which an app stays open.
`andymac4182.t3.agentuplink.dev` is the server. Tick a line in the list only when
everything under "What should happen" did.

## Use these builds

AWS is due to move to the first release that contains `b046b029`. Start after that
move, so that you go through the sheet once. A passkey or a linked machine from before
it goes on working, and so does the exit node named here. A Mac or phone app built from
the fork's `custom-t3-connect` needs it: before it, that phone app cannot sign in.

| What | Build |
| --- | --- |
| Relay, on AWS | [`v0.1.0-main.51872468459.634a94ffe06f`](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.51872468459.634a94ffe06f) |
| Exit node on the Mac | `tunnel-exit-node` of the same release, from the archive that ends in `aarch64-apple-darwin.tar.gz`. Not the one in the test kit, which was built by hand |
| T3 Code on the machine, and its web app | [Our fork](https://github.com/andymac4182/t3code), as the test kit in `live-test` starts it |
| Mac app | `T3-Code-0.1.18-arm64.dmg`, built from the fork at `1ae89328`, works before and after the move. T3's own app cannot sign in to this server |
| Phone app | A build from the fork. So far it has only run in the iPhone simulator |
| Phone app without a sign-in | T3's own, from the App Store. It adds one machine by its address and a pairing code |

**On a real iPhone** the fork's app has to be signed with your Apple account, on the
Mac, in the fork's `apps/mobile`. A free account does, without notifications:

```sh
T3CODE_IOS_PERSONAL_TEAM=1 T3CODE_IOS_PERSONAL_TEAM_BUNDLE_ID=dev.example.t3code vp run ios:release
```

Nobody has done this yet, so allow an hour. Without it, lines 4 and 8 can be shown on
the phone in the simulator only, and line 22 with T3's own app.

In every app choose **Use your own server**. The other buttons on the first page go to
T3's own service.

## 1. A real passkey (line 3, 5 minutes)

On the Mac, with Touch ID, and on the phone.

1. Ask for an invitation when you are ready, because it lasts an hour and works once.
2. Open it in Safari or Chrome and choose **Add a passkey**.
3. Open the invitation again.
4. On the phone, look whether the passkey is there already, from iCloud Keychain or a
   password manager. Otherwise ask for a second invitation and open it there. Make it
   after the first was used, because a new one replaces the last.

The sign-ins of steps 2 and 3 are the second half of this line.

**What should happen:** the system's own prompt comes up each time. The page says that
the passkey was added. The used invitation is refused. Every later sign-in needs only
the passkey.

## 2. Link the Mac with the released files (line 6, 5 minutes)

```sh
mkdir -p ~/agentuplink-634a94ff && cd ~/agentuplink-634a94ff
gh release download v0.1.0-main.51872468459.634a94ffe06f -R andymac4182/agentuplink \
  -p '*aarch64-apple-darwin.tar.gz*'
shasum -a 256 -c *.sha256 && tar xzf *.tar.gz
export LIVE_CONNECTOR="$PWD/bin/tunnel-exit-node"
"$LIVE_CONNECTOR" --version && grep sourceSha release.json    # 634a94ffe06f...
```

Then in the same terminal, in `live-test`: `./t3.sh builder connect link`, open the
address, **Go on**, **Use a passkey**, compare the code, **Yes, sign in**. Then
`./t3.sh builder serve`, and leave it running.

**What should happen:** `Authorized as andy`, and within a minute
`./t3.sh builder connect status` says that other devices can reach this machine.

These files are not signed by a registered Apple developer. A copy that a browser
saved [is stopped by macOS](t3-connect-acceptance.md#the-released-files-on-a-mac); one from `gh` is not marked as downloaded. Whoever
you invite will meet this, so note what macOS says if it says anything.

## 3. Sign in with each app, and work (lines 4 and 8, 15 minutes)

Do the same in the web app, the Mac app and the phone app:

1. **Use your own server**, `andymac4182.t3.agentuplink.dev`, **Continue**, **Sign in**,
   **Use a passkey**, **Yes, sign in**.
2. Open the machine, send a message, and wait for the answer.
3. Open a terminal and run `ls`.
4. Open the diff. On the phone: **⋯**, **Git controls**, **Review changes**.

The web app is the address that `serve` printed, on this Mac. Open that link once, then
**Settings**, **Connections**.

**What should happen:** the Mac and phone apps come back from the browser signed in, by
themselves. Each app shows the Mac online, and what one of them sends shows in the other
two. In rehearsal a sign-in took about 35 seconds.

## 4. Change networks, and close the lid (line 22, 10 minutes)

1. On the phone, with a conversation open, turn Wi-Fi off, so that it goes on over mobile
   data. Send a message. Turn Wi-Fi on and send another.
2. Close the Mac's lid for two minutes, open it, and unlock it.

**What should happen:** both messages get an answer without a new sign-in. The phone shows
the Mac offline while the lid is closed, and online again within a minute after.

For the first half with T3's own app: `./t3.sh builder auth pairing create --base-url
ADDRESS`, with the machine's address, and scan or type what it prints.

## 5. Leave an app open for a day (line 15, 2 minutes now and 2 tomorrow)

**On hold: skip this step for now.** The owner wants no day-long tests at the moment.

Leave the Mac app open with a conversation and a terminal, `serve` running and the Mac
awake (`caffeinate -s`, on power). After 25 hours, before touching anything else, send a
message and type in the terminal.

**What should happen:** both work, with no sign-in and no reload. That is past the hour
that a sign-in token lasts and the 24 hours that one connection may.

## 6. A package upgrade on the server (line 25, 5 minutes, not on your devices)

For the session that runs the server; you only watch the app. Keep it open with a terminal
in which `while :; do date; sleep 1; done` runs. On the host, as root:

```sh
systemctl show -p ActiveEnterTimestamp agentuplink-redis agentuplink-relay
DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall libc6
needrestart -r a
systemctl show -p ActiveEnterTimestamp agentuplink-redis agentuplink-relay
```

That is what an unattended upgrade of the same library sets off, as on 24 December. These
commands have not been tried on the host. A full reboot, `systemctl reboot`, is worth a
second try while the app is still open.

**What should happen:** Redis keeps its start time and the relay may get a new one. The
app works again within a minute, by itself, and the terminal has gone on. After a reboot
it takes as long as the server does to start, and then a minute.

## Afterwards

Write what happened into the **AWS** column of [the list](t3-connect-acceptance.md).
`./t3.sh builder connect unlink` takes the Mac off again.
