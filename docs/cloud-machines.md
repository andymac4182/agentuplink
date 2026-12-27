# Cloud machines

The machine manager starts, pauses and deletes machines at a cloud provider for
the people who sign in to a relay's [public tenants](public-services.md), and
keeps one list of them. Each machine belongs to one person. All of that person's
apps see the same list.

It is a program of its own, [`packages/machine-manager`](../packages/machine-manager),
that runs beside the relay. The relay checks who asks and passes the request on.
The manager holds the provider keys, so the program that faces the internet has
none.

**These are the first steps of several.** It works with containers of the Docker on
one computer. T3 Code runs in them and joins its person's account by itself, and an app
that is signed in can list, start, pause and delete them through the relay. The web, desktop
and phone apps that show them are on a branch of a T3 Code fork. See
[what is missing](#what-is-missing).

## Try it

With Docker, Redis and Node 22.18 or later:

```sh
cd packages/machine-manager
npm ci --ignore-scripts
TEST_REDIS_URL=redis://127.0.0.1:6379 MACHINES_TEST_DOCKER=1 npm run check
```

That runs every test, one of them with four people who have 30 containers each.
The tests use names of their own in Redis and delete every container they make.

To run the program itself, make two secrets and start it:

```sh
openssl rand -base64 32 > relay-secret
openssl rand -base64 32 > vault-key
MACHINES_NAMESPACE=try \
MACHINES_RELAY_SECRET_FILE=relay-secret MACHINES_VAULT_KEY_FILE=vault-key \
MACHINES_REDIS_URL=redis://127.0.0.1:6379 MACHINES_DOCKER=1 \
  node src/main.ts
```

| Setting | Meaning |
| --- | --- |
| `MACHINES_NAMESPACE` | Tells this server's keys and machines from another's |
| `MACHINES_LISTEN` | `127.0.0.1:7460`. Never a public address |
| `MACHINES_RELAY_SECRET_FILE` | What the relay proves itself with |
| `MACHINES_VAULT_KEY_FILE` | Seals the customers' provider keys. Without it they are lost |
| `MACHINES_REDIS_URL` | The relay's own Redis will do |
| `MACHINES_DOCKER` | `1` offers this computer's Docker as a provider. For tests only: a container shares this computer's kernel |

Then tell the relay where it is, and give a tenant cloud machines:

```toml
# The relay's configuration
[public.machines]
secret_file = "/etc/agentuplink/machines-secret"   # what MACHINES_RELAY_SECRET_FILE names
manager = "127.0.0.1:7460"                         # loopback or a private address

# The tenant's file
[machines]
admins = ["ann@example.com"]
```

An admin is named by a proven address, by the subject that the identity provider gives
them, or by the name they were invited under with a passkey. Without both tables the
relay answers `404` to every call below. Update every relay of a cluster before the
first tenant has `[machines]`: an older one does not know the table, and cannot
read that tenant.

### One manager for each cluster

A cluster of relays with its own Redis has a manager of its own, with a namespace of its
own. It learns from the relay which address a tenant is served at, so the domain does not
matter to it, and it knows nothing of other clusters. Run a copy beside each relay: any of
them answers, and one of them does the work.

A tenant that moves to another cluster takes its keys in Redis along, everything below
`{machines:<namespace>:<tenant>}:`. No command does that yet, and the namespace is part
of the label its machines have at the provider. Until then, delete its machines first.

### With T3 Code in it

[`machine/Dockerfile`](../packages/machine-manager/machine/Dockerfile) makes an image with
T3 Code and the connector. Its build folder needs a Linux build of T3 Code from
[our fork](https://github.com/andymac4182/t3code), because a released T3 Code refuses this
server, and the `tunnel-exit-node` of this repository:

```sh
cp packages/machine-manager/machine/{Dockerfile,start.mjs,access.mjs,setup.mjs} target/debug/tunnel-exit-node "$BUILD"
docker build -t agentuplink-t3-machine "$BUILD"      # which also has t3/, unpacked
TUNNEL_CATALOG_REDIS_URL=redis://127.0.0.1:6379 \
  node scripts/t3-connect/machine.mjs agentuplink-t3-machine ../t3code
```

That starts a relay and the manager, signs a person in, and asks for a machine as an app
does. It waits until T3 Code has joined the person's account, reaches it through its tunnel,
has it fetch a repository from a pretend GitHub and push to it, and has Claude Code work on it
with a pretend Anthropic. With a checkout of T3 Code, an app then starts a thread on it. It
looks for the customer's key on the whole machine and in its memory. Then it pauses and resumes it, checks
that it is not deleted with work on it, and then that it is off the person's list.

## How a machine joins

T3 Code can ask an email address to be let in: `t3 connect --for ann@example.com`. Someone
who has that address says yes on another device, and the machine never gets the account's
sign-in. A cloud machine does the same, with a pass in place of the address, and the relay
says yes itself.

The manager signs a pass with that secret for one machine, one account and one tenant,
for an hour. The first machine key to show it is let in, and nobody after it. So a stolen
machine can act as itself and cannot reach the person's other machines. T3 Code needs no
change for this. Without `[public.machines]`, a pass is an address that nobody has.

The relay tells the manager which environment joined, so that `environmentId` in the list
says which one an app opens. When the machine is deleted, the manager tells the relay, at
the tenant's own address and signed with the same secret, and the environment leaves the
person's list. It tries for a day.

Whoever has the secret can add a machine to any account of the relay. Keep it as you keep
the relay's own keys.

### Opening a machine during startup

The manager gets the environment ID when the relay accepts the machine's pass.
The account list shows the link a little later. The machine still has to start
its connector and serve T3 Code. An immediate Open can therefore find the link
and get `environment_endpoint_unavailable` on the first credential request.

To check readiness on an individual relay, set `wait_for_ready = true` under
`[public.machines]` in its local configuration. The setting defaults to false.
It applies to cloud machine links of tenants with `[machines]` only. Each such
connect asks the linked host for a signed health response first. Only a tunnel
that is down or an unreachable origin permits another health check. The relay
checks immediately, then at most 19 more times at 250 ms intervals. An invalid
answer, a timeout, cancellation or an HTTP error ends the check. No descriptor
is returned to the caller.

Before asking for one credential, the relay checks that the link, device and
client access still hold. A port change on that device is allowed. The clock
starts at API entry, including admission, body reading and the initial lookup.
All readiness work must finish before five seconds. The relay reserves the
next three seconds for checking access, signing and getting the mint reply.
The API has a ninth second to return its answer. A reply at a cutoff is late.
Ordinary connects and status retain their per-call timeouts.

If the host goes away after it answered, the mint can still fail. The relay
does not replay it. A lost reply leaves issuance uncertain, and the app can
start another connect. The opt-in path adds a signed round trip and access
checks even for a healthy machine. When [waiting for a returning
device](public-services.md#apps-that-are-faster-than-their-device) is enabled,
the relay allows that wait up to four of the five readiness seconds. The
cloud check remains independent and can cover a new machine on a relay
that has been running for a long time.

The loopback test requires an isolated Redis primary in
`TUNNEL_CATALOG_REDIS_URL`. Each run covers cloud checking both off and on.
Run both commands to cover all four settings.

```sh
cargo test --locked -p tunnel-relay --test public -- --ignored machines::first_open:: --test-threads=1
T3_CONNECT_TEST_DEVICE_RETURN=1 cargo test --locked -p tunnel-relay --test public -- --ignored machines::first_open:: --test-threads=1
```

## Its repository

A machine fetches the repository it was asked for into `/workspace`, once, switches to the
branch or makes it, and adds it to T3 Code as a project. `checkout` in the list says how far
it is: `waiting`, `ready`, `no_access` or `failed`. It keeps trying while it runs.

A public repository needs nothing more. For a private one, and to push, each customer adds a
**GitHub App of their own**, as they add their own account at a provider. There is no App of
ours that could open every customer's code, and none can claim another's.

1. An admin registers an App in their organization at GitHub, private to it and without a
   webhook, that may read and write the contents of repositories. They install it on the
   repositories they choose.
2. They give its client ID and a private key: `PUT /v1/machine-github` with `clientId`,
   `privateKey` and `write` (`false` lets machines only fetch). The manager tries it at
   GitHub first and keeps the key sealed, like a provider's.
3. A machine then gets a token for its own repository alone, which GitHub ends after an hour.
   Both have to allow the repository: the App, and `repositories` in the settings.

**Everyone in the team can start a machine on any repository that both allow**, and read and
push to it there, even if their own GitHub account cannot. The manager does not know people's
GitHub accounts. So list only repositories that the whole team may have.

**The token is in the machine's memory and nowhere else.**

- The manager signs a *ticket* and hands it to the machine through the provider. It works once
  and for a minute, so one that a provider logs is worth nothing. The machine shows it at the
  customer's own address (`POST /v1/machine-access`), the relay checks who signed it, and the
  manager asks GitHub for the token only then.
- [`access.mjs`](../packages/machine-manager/machine/access.mjs) holds the token, and
  git asks it, as a credential helper, for this one repository. The next token comes after 40
  minutes, while the old one still works.
- Before a pause, after the look for unsaved work, and before a delete, the machine ends its
  token at GitHub. So what a provider saves of its memory holds none that works. A machine that
  stops by itself cannot do that, and GitHub ends its token within the hour.
- The key and the tokens are in no log. The manager's log says which machine got access to
  which repository, and when.

An agent on a machine can use the token as git does, to read and push to that repository. Rules
that protect a branch at GitHub hold for it too, and changes to `.github/workflows` are
refused. Commits carry the App's name, `name[bot]`, unless someone sets another.

**An admin sees** the App, its key's fingerprint as GitHub shows it, and whether machines may
push (`GET /v1/machine-settings`), the repositories it opens now (`GET /v1/machine-github`),
and when each machine last got access (`gitAccessAt` with `?everyone=1`). `DELETE
/v1/machine-github` gives no machine another token. To end those there are at once, suspend
the App at GitHub. Whoever leaves the team has their machines paused, which ends the tokens.

The manager has only been tested with a pretend GitHub, which checks signatures, tokens and
real `git` requests as GitHub's documents describe them.

## How large a machine is

Providers let one say this in quite different ways. Some take any number of processors and any
memory, some have a list, and some hold the memory to a ratio of the processors. So each
provider describes its own inputs, and an app shows them without knowing the rules:

```json
{ "inputs": [
    { "id": "kind", "label": "Kind of CPU", "kind": "choice", "value": "performance",
      "options": [{ "value": "shared", "label": "Shared" }, { "value": "performance", "label": "Performance" }] },
    { "id": "memoryGb", "label": "Memory", "kind": "number", "value": 16,
      "min": 16, "max": 64, "step": 2, "unit": "GB", "optional": false } ],
  "changed": ["memoryGb"],
  "size": { "cpus": 8, "memoryGb": 16, "diskGb": null, "arch": "x64" },
  "estimatedUsdPerHour": 0.43, "limitUsdPerHour": null }
```

- **There are two kinds:** a `choice` from a list, and a `number` with a least, a most and steps.
  An `optional` number may be `null`, for whatever the provider gives.
- **After each change the app asks again** with `{ "values": { "kind": "performance", … } }`, and
  shows what comes back. `changed` names what no longer fitted and became the nearest that does.
  The limits of an input depend only on those before it, so nothing jumps above the one that
  someone just changed.
- **`id` is for the app's own words.** Apps translate `size`, `cpus`, `memoryGb`, `diskGb` and
  `arch`, and show `label` for any other.
- **A provider may have no inputs,** as when a template already has its size.

`size` of `POST /v1/machines` is either such `values` or the name of a size in the settings.
Nobody gets another size than they asked for: it is refused with `unsupported` and the `inputs`.

An admin decides who may use them. With no `sizes` in the settings, people set the inputs
themselves. Once an admin names some, as `{ "usual": { "values": { … } } }`, people choose from
those, unless `ownSizes` is `true`. `limits.usdPerHour` holds either to a price for one machine.
The price of a named size is from the day that it or the provider's key was last saved.

Settings that the first version saved have no prices, so nobody can start a machine with them:
the answer is `settings_outdated`, and `/v1/machine-options` and an admin's
`/v1/machine-settings` say `needsSaving`. Machines that exist go on. An admin sees the nearest
sizes that the provider has, and only has to save them. `size_gone` is the answer to a name
that is not in the settings any more.

## What a repository runs first

A repository can say in its `t3.json` what a new copy of it needs, as T3 Code has it for
worktrees: the first of `scripts` with `runOnWorktreeCreate`. On a cloud machine **it runs only
after the machine's person has read that command and said yes**. Nobody can say it for them,
an admin neither.

The list has it as `setup`, with the `command` and a `state`: `asks`, `approved`, `running`,
`done`, `failed` with an `exitCode` (`null` when it was cut off), `skipped` or `unsupported`.
`POST /v1/machines/{id}/setup` answers with the same `command`, `run` and perhaps `remember`.
What runs is that text, whatever the file says by then. With `remember` the same command of the
same repository runs on that person's next machines without a question, for 90 days after they
last said so, until they answer one with `"run": false` or leave the team. That is a yes to the
command and not to what it leads to: `npm ci` runs whatever the repository names that day.

**It cannot read a token, or the person's sign-ins.** It runs as another user of the image,
`setup`, with an environment of its own:

- The agents' home folder, the programs that hold the tokens, and what the machine was started
  with are closed to it. It has the network, as any program there.
- It gets a copy of the repository in the repository's place, and not the repository. If it
  could change files that belong to the agents' user, it could make a folder that git trusts,
  with settings that start a program when T3 Code looks at it.
- When it is over, or after half an hour, every program of that user is ended. Only then does
  the machine take over what it made: new files, and new content of files that were there. The
  history, git's settings and whatever it deleted stay as they were.
- What it printed is on the machine, in `/tmp/agentuplink-setup/log`.

After that its files are part of the repository's folder like any other. An agent that runs the
repository's tests runs its code as the agents' user, who can ask for the tokens.

While it runs the machine counts as busy. A machine that loses its power meanwhile puts the
repository back when it runs again, and the setup is `failed`. A command that cannot be shown as
it is, because it is over 2,000 characters or has characters that hide or turn text, is
`unsupported`, and so is every one at a provider that cannot run a program as another user.

## Its AI provider

Each customer adds **an API key of their own**, and the agents on its machines work with it.
Anthropic's is the only one so far, for Claude Code. Without a key, whoever uses a machine
can sign in to Claude Code there themselves.

1. In the [Claude Console](https://platform.claude.com) an admin makes a workspace for cloud
   machines alone, **sets its monthly spend limit there**, and makes a key in it. That limit is
   the one that holds. The manager cannot see it, or whether there is one.
2. They give the key: `PUT /v1/machine-ai-keys/anthropic` with `key`. The manager tries it with
   a request that costs nothing and keeps it sealed. Nobody is shown it again, only its last
   four characters, who gave it and when.
3. They can set `monthlyAiTokens` for the customer, and `monthlyAiTokensPerMachine`, under
   `limits` in the settings.

Those two are a second line. They count tokens, in units of one input token: output counts
five, a read from the cache a tenth, and a write to it 1.25 or 2. An answer that has begun is
not cut when a limit is reached.

Anthropic says at the end of an answer how much it was. When nobody waits for that, as after
Stop in Claude Code, the manager counts an estimate instead: one token for three characters
that were written or asked, or 60 for each second that it took, whichever is more. The log has
`estimate: 1` then. What stays uncounted is what a manager was passing on when it died, and
what Anthropic charges by the use, as for a web search.

**The key never reaches a machine.** A machine asks at its customer's own address,
`/v1/machine-ai/anthropic/…`, with a token of its own. The relay checks who signed that, and
the manager puts the key in its place and sends the request on. So prompts and code pass
through the relay and the manager, which keep and log none of it: only how many tokens.

- The token comes with the one for the repository, by the same ticket, and is as secret. It is
  signed for one machine and one run of it, and ends after an hour. A new one comes after 40
  minutes.
- With every request the manager looks whether that run still goes on, whether its person is
  still in the team, and whether the customer has a key. So a token from before a pause is
  worth nothing. A request that goes on is looked at every 5 seconds, and cut when any of that
  is over or an admin put another key there. If the manager cannot reach Redis, that takes up
  to 30 seconds.
- Requests of two customers never share a connection to the provider. Each is written anew, with
  its length stated by the manager, and one whose own length is unclear is refused.
- A machine can ask for messages, for a count of their tokens, and for the list of models, and
  for nothing else of the customer's account. At most 64 requests go on at once.
- A machine whose agent waits for an answer counts as used, and is not paused.

**A repository cannot have the token sent elsewhere by its settings.** Claude Code's managed
settings on a machine name the address, and turn off other services and proxies, which go
before those of a repository. But a program that runs on the machine as its person can ask for
the token, as Claude Code does. It is then good for that customer's models, from anywhere, for
as long as the machine runs and an hour at most.

`DELETE /v1/machine-ai-keys/anthropic` takes the key away. To be sure that a key is dead,
delete it in the Console too. The AI provider's key is sealed for one customer and one
provider: its record moved to another opens nothing.

The manager has only been tested with a pretend Anthropic, and with the real Claude Code.

## The calls

An app sends them to its tenant's own address, signed with the access token and the key
that it connects to a machine with: `Authorization: DPoP …`, a `DPoP` proof, and the scope
`environment:connect`. The [managed devices](t3-connect.md#managed-phones) of a tenant count
here too. `t3_connect.cloud_machines` in the tenant's discovery document says that it has
them, and `available` in the options that an admin has set them up.

The relay takes nothing from the app's headers. It passes on the method, the path and the
body, with `Authorization: Bearer <the shared secret>`, `x-agentuplink-tenant`,
`x-agentuplink-origin`, `x-agentuplink-account`, and `x-agentuplink-admin: 1` for an admin.

| Call | What it does |
| --- | --- |
| `GET /v1/machine-options` | Sizes that an admin named with an estimated price, whether people may say one themselves (`ownSizes`), repositories, limits, and whether the asker is an admin (`isAdmin`), who can set them up |
| `POST /v1/machine-size` | The provider's own [inputs for a size](#how-large-a-machine-is), as they are after `values` |
| `POST /v1/machines` | Asks for a machine: `requestId`, `size`, `repository`, `branch`, `prompt`, `startedFrom` |
| `GET /v1/machines` | The person's machines, and a `cursor` |
| `GET /v1/machines/changes?after=` | Waits up to 25 seconds for the next change after a cursor. `reset` means: read the list again |
| `POST /v1/machines/{id}/pause`, `/resume`, `/extend` | |
| `POST /v1/machines/{id}/setup` | The person's answer to [what the repository wants to run](#what-a-repository-runs-first) |
| `DELETE /v1/machines/{id}` | Refuses with `unsaved_work` unless nothing would be lost, and says what in `work`. A paused machine always needs the confirmation |
| `GET`, `PUT /v1/machine-settings` | Admins: sizes, whether people may say one themselves, image, repositories, limits, idle time. `GET` also says which cloud and AI providers there are to choose from (`offers`) |
| `PUT`, `DELETE /v1/machine-provider` | Admins: the customer's own account at a provider |
| `GET`, `PUT`, `DELETE /v1/machine-github` | Admins: the customer's own [GitHub App](#its-repository), and what it opens |
| `PUT`, `DELETE /v1/machine-ai-keys/{provider}` | Admins: the customer's own key at an [AI provider](#its-ai-provider) |
| `GET /v1/unknown-machines` | Admins: machines at the provider that the list does not have, with age and size |
| `POST /v1/unknown-machines/{id}/keep` | Admins: it stays, and is no longer counted in `unknownMachines` of the settings |
| `DELETE /v1/unknown-machines/{id}?confirm=unsaved_work` | Admins: it goes, with whatever is on it |

`GET /v1/environments` has a `cloudMachineId` for each environment that runs on a cloud
machine. T3 Code's apps connect to every environment of an account by themselves, so an app
has to leave these out until someone opens one, and call `extend` while someone uses it.

Four more are the relay's own, and it passes no app's request on to them:

| Call | What it does |
| --- | --- |
| `POST /internal/machines/{id}/report` | Whether an agent is `busy`, and the `environmentId` |
| `POST /internal/machines/{id}/access` | Swaps a machine's `ticket` for its tokens |
| `/internal/machines/{id}/ai/{provider}/…` | What a machine asks an AI provider |
| `POST /internal/person-left` | Pauses the machines of someone who was taken off with `remove-person` |

`?version=` on a change says which version the app saw. If there is a newer one,
the answer is `changed`. `?confirm=busy,unsaved_work` says that the person was
told and wants it anyway. An admin's `?everyone=1` lists the whole team's.

A refusal has an `error` for the app to put into words: `limit_reached`,
`budget_reached`, `repository_not_allowed`, `busy`, `unsaved_work`, `changed`,
`not_set_up`, `settings_outdated`, `size_gone`, `provider_refused`, `provider_unavailable`, `machines_exist`,
`github_refused`, `github_unavailable`, `ai_refused`, `ai_unavailable`, `unsupported`, `forbidden`, `not_found`, `invalid`,
`unavailable`.

## How it behaves

- **Asking twice makes one machine.** The same `requestId` of the same person
  answers with the machine it made.
- **There is no limit on machines** unless an admin sets one, for each person, for
  the team or as money in a month. The provider's plan has its own. A machine over
  that waits as `creating` with the reason `provider_quota`.
- **Money is booked ahead**, for the time a machine may run without the manager,
  and what was not used is given back. So the limit holds although many machines
  start together. It is an estimate from the provider's prices: set a limit with the
  provider too.
- **An idle machine is paused** after 30 minutes. Nothing deletes it by itself. After 7
  days (`keepDays`) its reason becomes `expired`, or `unsaved_work` if something on it may
  be [unsaved](#unsaved-work), so that an app can ask its person. A paused machine may cost
  something until then.
- **A machine with an agent at work is not idle.** T3 Code tells the relay what its agents
  do, every four minutes while one works, and the relay tells the manager. The image turns
  this on. The relay then keeps the titles of threads and projects for a day, as it does for
  the phones of anyone who has alerts on.
- **A machine stops by itself** within 30 minutes if the manager is gone. Its time is renewed
  every 15 minutes, whatever people do on it. The list shows that one has stopped as soon
  as it is next asked about its repository, or within a minute.
- **The provider is asked again** until it has done what was wanted. A start that
  cannot work, or that no provider has room for within 30 minutes, fails.
- **What ran is never taken for a failed start.** If the manager was gone when a machine
  started, it finds the machine later and keeps it, paused if its time ran out, as one that
  nobody could look at.
- **Each minute the list is compared** with what the provider has. A listing that
  fails changes nothing.
- **A machine that the list does not have is never deleted by itself.** The list may be the
  one at fault: an empty Redis, an older copy, or the wrong address. A machine with our
  label is paused and keeps its disk, and an admin sees its age and size and says whether
  it goes. Nor does an older copy's word count that a machine holds nothing unsaved: after
  two minutes with no manager, or when Redis goes back in time, what pauses found is
  forgotten.
- **A key that shows none of the machines is refused**, because it is most likely from
  another account. `otherAccount: true` with it gives those machines up here. They stay at
  the provider.
- **One process works at a time.** Another one answers apps all the same, and takes
  over the work within 15 seconds.
- **`tunnel-relay public remove` refuses** a tenant that still has machines, because
  nobody could see them any more.

### When a disk is deleted

One function decides it, `mayGo` in [`disposal.ts`](../packages/machine-manager/src/disposal.ts),
and one place makes the call. All of this has to hold:

1. **A person said that this machine goes**: its owner, or an admin. Time, a failed start, a
   missing record, a lost Redis and someone's leaving are no reasons.
2. **They knew what goes with it.** Either they confirmed `unsaved_work`, and then it goes,
   whatever it does by now. Or it was running, and a look at it found nothing. Then it is
   looked at once more right before it is deleted. Anything but a plain zero keeps it, and so
   does anyone who used it, or an agent that worked, at any time since they said so.
3. **It stands still first.** An empty machine is paused before it is deleted, and nobody who
   came to it by then is passed over. A delete that the provider carries out minutes later then
   takes nothing with it that came meanwhile, and the next worker goes on with the delete, as
   long as the `generation` is the same and for an hour. A provider that cannot pause, or gives
   no `generation`, deletes the machine as it is.
4. **The worker that asks the provider holds the claim.** It writes one in the machine's record
   (`claimedUntil`), and only if this is still the same delete and nobody else has one. A
   worker that comes back late finds another record or another's claim, and does nothing. A
   claim lasts two minutes by the clock of Redis, so clocks of managers may differ. Until then
   no other worker decides anything about the machine. A look that began more than 100 seconds
   ago is not used.

So a paused machine always needs a confirmation. What its pause found may be days old: when a
branch has been deleted from its remote since, the machine has the only copy. The answer says
what was found and when (`unsaved`, `work` and `asOf`), and `unsaved` is `null` when the
machine ran again since. A provider's driver says so with a `generation`, which is new each
time a machine runs. A machine that has failed is kept, and one in between is waited for.

What is kept in the end is paused, and its person sees why. What the provider has is read
once for each decision, so that nothing that appears later goes with it.

**One gap is left.** No provider can look at a machine and pause it in one step. What is
written after the look has passed it, and without T3 Code saying that anyone is at work, is
not seen. That is as long as the look takes, and at most the 100 seconds above. Whoever wakes
a machine at the provider itself, past the manager, right before it goes is not seen either.

A request that is held back until its claim is over cannot be called back. A late delete finds
a machine that stands still. Where the provider cannot pause, its person may have been told
meanwhile that it is kept, and then sees that it is gone. A late pause stops a machine that its
person has resumed since, and they resume it again. `test/clocks.test.ts` has each of these.

### When someone comes back

A pause for being idle is called off when someone uses the machine (`extend`, `resume`) or an
agent begins to work. If the provider has been asked already, the machine resumes right after
it has paused, and `extend` answers `200` with `pausing`. A pause that a person asked for ends
only with `resume`; `extend` answers `changed`, since an open app sends it by itself.

[Every state of a cloud machine](cloud-machine-states.md) lists what comes of everything that
can happen, in every state. `test/states.test.ts` holds the manager to each line of it, and
`test/between.ts` does the same things between any two steps of a worker, with and
without another worker taking over meanwhile, and between any two steps of what a person asks for.

`test/disposal.test.ts` puts starts, pauses, deletes, late answers, a manager that dies before
or after any call, machines that others wake and use, sweeps and an older copy of Redis in
random orders. It fails if a machine goes without someone's word, or with work that they were
not told of, or if one is left that no list shows. `DISPOSAL_ROUNDS` sets how many.

### Unsaved work

Just before a pause, and when someone deletes a running machine, the manager runs
[`unsaved.mjs`](../packages/machine-manager/machine/unsaved.mjs) on it. The program goes
along with the call, so an image needs only `node` and `git`. It has to run as the user
that the agents run as, and repositories belong in `/workspace` or the home folder.

It counts files that are not committed, commits, tags and stashes that no remote has,
files that git was told not to check, a merge or rebase under way, and files that are in
no repository. It looks at every repository, worktree and submodule. Only what a remote
says that it has now counts as saved, its pull requests included. A tag has to point at the
same thing there. A remote on the machine itself does not count.

A machine is kept whenever the answer is not a plain zero: a remote that does not answer,
a repository that cannot be read, a look that takes over a minute, an agent that was still
at work, or a provider that runs no programs. An answer counts only until the machine is
asked to resume, or is found running.

It does not see files that git ignores, such as `.env`, hidden files in the home folder,
commits that only a reflog remembers, or a T3 Code conversation. These go with the machine.

Redis holds everything, under `{machines:<namespace>:<tenant>}:`. Like the relay's
own records it needs Redis persistence.

## Adding a provider

A driver has six calls: `describe`, `sizing`, `create`, `get`, `list` and `delete`. It adds
`pause`, `resume`, `renew` and `run` where the provider can. [`driver.ts`](../packages/machine-manager/src/driver.ts)
says what each has to promise. Then it passes the shared tests:

```ts
import { driverContract } from '@agentuplink/machine-manager/testing';
```

`sizing` gives the [inputs for a size](#how-large-a-machine-is), what they come to and the price
for an hour. With `SizeForm` it reads like the provider's own rules:

```ts
async sizing(image, asked) {
  const form = new SizeForm(asked);
  const cpus = form.number('cpus', { min: 1, max: 8, usual: 2 });
  const memoryGb = form.number('memoryGb', { min: cpus * 2, max: cpus * 8, step: 2, unit: 'GB', usual: cpus * 4 });
  return form.done({ cpus, memoryGb, diskGb: null, arch: 'x64' }, cpus * 0.05);
}
```

`create` refuses what `sizing` would change. An input has to be one that the provider holds to.
Docker has none for the disk on most computers: many of its ways to store files take a size and
then do not hold to it, as we saw a container with 100 MB write 300.

The tests set every input to each of its ends, ask for the same machine twice, lose an answer, start a second manager, delete
twice, pause with work on the disk, tell one run from the next, let a machine's time run out with no manager, run a
program, run one as another user, and check each error. They fail if anything is left at the provider.

## How many machines

An account may have as many as its tenant's `max_tunnels_per_user` says, up to the
relay's `max_devices`. Both can be raised. Measured with
`many_machines.rs`, pretend machines that all share one address, a debug build and four
processors on one computer:

| Machines of one account | All connect | All are back after the relay restarts |
| ---: | ---: | ---: |
| 80 | 3.7 s | 4.2 s |
| 300 | 9.7 s | 12.0 s |
| 1,000 | 35 s | 34 s |

What to raise, for one relay:

| Machines | `max_devices` | Open files |
| ---: | --- | --- |
| 100 to 700 | 1,024, the default | Two for each machine |
| 1,000 | 1,500 or more | At least 4,096 |

On a relay with other devices, tenants have three quarters of `max_devices`, and
`max_devices_per_user` has to be raised too. `deploy/aws/t3-connect.sh` sets it to 64.

Three shares of [the public listener](public-services.md#shares) do not grow with it:
384 streams for everyone, 128 for one account's devices and 96 for one network. An app
that opens every machine at once meets them at about 96 machines with one app, or 32
with three. So an app has to read the list and connect only to what someone opens.

## What is missing

- A published machine image. Its parts are here, and T3 Code's Linux build is private
- The apps' screens, for people and for admins, in a real browser and on a real phone. They
  are on the fork's branch and were tried in a stand-in for a browser
- Agents other than Claude Code with a customer's key
- Git hosts other than github.com, `gh` for pull requests, and adding a GitHub App with one
  press instead of its key
- Moving a tenant's machines to another cluster
- Saving unpushed work before a pause
- Drivers for Daytona, E2B and Vercel
- Refusing the same provider account for two customers
