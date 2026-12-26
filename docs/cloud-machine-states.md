# Every state of a cloud machine

What comes of everything that can happen to a machine, in every state it can be in. The rules
behind it are in [Cloud machines](cloud-machines.md#how-it-behaves).

A cell says what the answer shows, and after the arrow where the machine is a few minutes
later if nothing else happens. One word means that both are the same. A word in *italics* is
the code of a refusal. *Empty*, *with work* and *unknown* say what the pause found. *Provider
asked* means that a worker has asked the provider, and that the answer was lost.

`packages/machine-manager/test/states.test.ts` tries every cell, also with a provider that then
fails each call once: that may take longer, and must end the same. After a change, write the
tables anew with `STATES_WRITE=1` and read what is different: each cell is a decision.

## What people do

| | pause | resume | extend | delete | delete, confirmed | leave |
|---|---|---|---|---|---|---|
| creating | *changed* → running | creating → running | creating → running | deleting → deleted | deleting → deleted | creating → failed |
| creating, no answer yet | *changed* → running | creating → running | creating → running | deleting → deleted | deleting → deleted | creating → paused, empty |
| running | pausing → paused, empty | running | running | deleting → deleted | deleting → deleted | pausing → paused, empty |
| running, an agent works | *busy* → running, busy | running, busy | running, busy | *busy* → running, busy | deleting → deleted | pausing → paused, unknown |
| pausing, idle | pausing → paused, empty | running | running | *unsaved_work* → paused, empty | deleting → deleted | pausing → paused, empty |
| pausing, idle, provider asked | pausing → paused, unknown | pausing, then resuming → running | pausing, then resuming → running | *unsaved_work* → paused, unknown | deleting → deleted | pausing → paused, unknown |
| pausing, asked | pausing → paused, empty | running | *changed* → paused, empty | *unsaved_work* → paused, empty | deleting → deleted | pausing → paused, empty |
| pausing, asked, provider asked | pausing → paused, unknown | pausing, then resuming → running | *changed* → paused, unknown | *unsaved_work* → paused, unknown | deleting → deleted | pausing → paused, unknown |
| pausing, budget reached | pausing → paused, empty | running → paused, empty | *changed* → paused, empty | *unsaved_work* → paused, empty | deleting → deleted | pausing → paused, empty |
| pausing, longest run | pausing → paused, empty | running | pausing, then resuming → running | *unsaved_work* → running | deleting → deleted | pausing → paused, empty |
| pausing, its person left | pausing → paused, empty | running | *changed* → paused, empty | *unsaved_work* → paused, empty | deleting → deleted | pausing → paused, empty |
| paused, nothing on it | paused, empty | resuming → running | *changed* → paused, empty | *unsaved_work* → paused, empty | deleting → deleted | paused, empty |
| paused, work on it | paused, with work | resuming → running | *changed* → paused, with work | *unsaved_work* → paused, with work | deleting → deleted | paused, with work |
| paused, nobody could tell | paused, unknown | resuming → running | *changed* → paused, unknown | *unsaved_work* → paused, unknown | deleting → deleted | paused, unknown |
| resuming | *changed* → running | resuming → running | resuming → running | *unsaved_work* → running | deleting → deleted | resuming → paused, empty |
| deleting, nothing was on it | *changed* → deleted | *changed* → deleted | deleting, used → paused, unknown | deleting → deleted | deleting → deleted | deleting → deleted |
| deleting, nothing was on it, provider asked | *changed* → deleted | *changed* → deleted | *changed* → deleted | deleting → deleted | deleting → deleted | deleting → deleted |
| deleting, confirmed | *changed* → deleted | *changed* → deleted | *changed* → deleted | deleting → deleted | deleting → deleted | deleting → deleted |
| deleted | *changed* → deleted | *changed* → deleted | *changed* → deleted | deleted | deleted | deleted |
| deleted, but there all the same | *changed* → deleted | *changed* → deleted | *changed* → deleted | deleted | deleted | deleted |
| deleted after a warning, but there all the same | *changed* → deleted | *changed* → deleted | *changed* → deleted | deleted | deleted | deleted |
| failed | *changed* → failed | *changed* → failed | *changed* → failed | deleting → deleted | deleting → deleted | failed |
| failed, but made after all | *changed* → paused, unknown | *changed* → paused, unknown | *changed* → paused, unknown | deleting → deleted | deleting → deleted | failed → paused, unknown |

## What the machine says

| | an agent works | an agent has stopped | T3 Code has joined |
|---|---|---|---|
| creating | creating → running, busy | creating → running | creating → running |
| creating, no answer yet | creating → running, busy | creating → running | creating → running |
| running | running, busy | running | running |
| running, an agent works | running, busy | running | running, busy |
| pausing, idle | running, busy | running | pausing → paused, empty |
| pausing, idle, provider asked | pausing, then resuming → running | pausing, then resuming → running | pausing → paused, unknown |
| pausing, asked | pausing → paused, unknown | pausing → paused, with work | pausing → paused, empty |
| pausing, asked, provider asked | pausing → paused, unknown | pausing → paused, unknown | pausing → paused, unknown |
| pausing, budget reached | running, busy | running → paused, with work | pausing → paused, empty |
| pausing, longest run | running, busy | running | pausing, then resuming → running |
| pausing, its person left | pausing → paused, unknown | pausing → paused, with work | pausing → paused, empty |
| paused, nothing on it | paused, unknown | paused, unknown | paused, empty |
| paused, work on it | paused, unknown | paused, unknown | paused, with work |
| paused, nobody could tell | paused, unknown | paused, unknown | paused, unknown |
| resuming | resuming → running, busy | resuming → running | resuming → running |
| deleting, nothing was on it | deleting, used → paused, unknown | deleting, used → paused, unknown | deleting → deleted |
| deleting, nothing was on it, provider asked | deleting, used → deleted | deleting, used → deleted | deleting → deleted |
| deleting, confirmed | deleting, used → deleted | deleting, used → deleted | deleting → deleted |
| deleted | deleted | deleted | deleted |
| deleted, but there all the same | deleted → deleted, and an admin sees it | deleted → deleted, and an admin sees it | deleted |
| deleted after a warning, but there all the same | deleted | deleted | deleted |
| failed | failed | failed | failed |
| failed, but made after all | failed → paused, unknown | failed → paused, unknown | failed → paused, unknown |

## What goes on without a word

| | nothing | the provider stopped it | others ran it and left work | it is gone at the provider | the manager was away for an hour |
|---|---|---|---|---|---|
| creating | creating → running | creating → running | creating → running | creating → running | creating → running |
| creating, no answer yet | creating → running | creating → paused, unknown | creating → running | creating → running | creating → paused, unknown |
| running | running | running → paused, unknown | running | running → deleted | running → paused, unknown |
| running, an agent works | running, busy | running, busy → paused, unknown | running, busy | running, busy → deleted | running, busy → paused, unknown |
| pausing, idle | pausing → paused, empty | pausing → paused, unknown | pausing → paused, with work | pausing → deleted | pausing → paused, unknown |
| pausing, idle, provider asked | pausing → paused, unknown | pausing → paused, unknown | pausing → paused, with work | pausing → deleted | pausing → paused, unknown |
| pausing, asked | pausing → paused, empty | pausing → paused, unknown | pausing → paused, with work | pausing → deleted | pausing → paused, unknown |
| pausing, asked, provider asked | pausing → paused, unknown | pausing → paused, unknown | pausing → paused, with work | pausing → deleted | pausing → paused, unknown |
| pausing, budget reached | pausing → paused, empty | pausing → paused, unknown | pausing → paused, with work | pausing → deleted | pausing → paused, unknown |
| pausing, longest run | pausing, then resuming → running | pausing, then resuming → running | pausing, then resuming → running | pausing, then resuming → deleted | pausing, then resuming → running |
| pausing, its person left | pausing → paused, empty | pausing → paused, unknown | pausing → paused, with work | pausing → deleted | pausing → paused, unknown |
| paused, nothing on it | paused, empty | paused, empty | paused, empty → paused, unknown | paused, empty → deleted | paused, empty |
| paused, work on it | paused, with work | paused, with work | paused, with work → paused, unknown | paused, with work → deleted | paused, with work |
| paused, nobody could tell | paused, unknown | paused, unknown | paused, unknown | paused, unknown → deleted | paused, unknown |
| resuming | resuming → running | resuming → running | resuming → running | resuming → deleted | resuming → running |
| deleting, nothing was on it | deleting → deleted | deleting → paused, unknown | deleting → paused, with work | deleting → deleted | deleting → paused, unknown |
| deleting, nothing was on it, provider asked | deleting → deleted | deleting → deleted | deleting → paused, with work | deleting → deleted | deleting → paused, unknown |
| deleting, confirmed | deleting → deleted | deleting → deleted | deleting → deleted | deleting → deleted | deleting → deleted |
| deleted | deleted | deleted | deleted | deleted | deleted |
| deleted, but there all the same | deleted | deleted → deleted, and an admin sees it | deleted → deleted, and an admin sees it | deleted | deleted → deleted, and an admin sees it |
| deleted after a warning, but there all the same | deleted | deleted | deleted | deleted | deleted |
| failed | failed | failed | failed | failed | failed |
| failed, but made after all | failed → paused, unknown | failed → paused, unknown | failed → paused, unknown | failed | failed → paused, unknown |
