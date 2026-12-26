# Machine manager

Starts, pauses and deletes cloud machines for the people who sign in to an
agentuplink server, and keeps the one list of them.

[Cloud machines](../../docs/cloud-machines.md) says what it does, how to try it, its
calls, and how to add a provider.

| File | What it is |
| --- | --- |
| `src/manager.ts` | Decides what happens to each machine |
| `src/machine.ts` | A machine's record, and the only changes its state can make |
| `src/store.ts` | The records in Redis, with the check of every limit |
| `src/driver.ts` | What a provider has to do |
| `src/drivers/` | The providers |
| `src/testing/` | The tests every driver passes, and a pretend provider |
| `src/http.ts`, `src/main.ts` | The program |
