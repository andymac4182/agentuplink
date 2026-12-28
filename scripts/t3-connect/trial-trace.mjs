// One fresh W3C parent per opted-in connect POST. The relay takes the
// trace ID from this header and generates a separate open_id for the POST.
// Only the parent leaves this closure, for the synthetic request itself.
import { randomUUID } from "node:crypto";

const id = () => randomUUID().replaceAll("-", "");
const messages = new Map([
  ["t3-connect: waiting for machine health", "health"],
  ["t3-connect: machine mint prepared", "prepared"],
  ["t3-connect: machine mint verified", "verified"],
]);

export function openTrace() {
  const trace = id();
  let open;
  let valid = true;
  const prefix = [];

  // The reader supplies complete lines from one bounded, append-only log.
  // Re-read the prefix at gate arming, release, reply headers and stop.
  // A changed prefix cannot replace an event that already opened the gate.
  function read(log) {
    const counts = { down: 0, unreachable: 0, prepared: 0, verified: 0 };
    let index = 0;
    for (const line of log.split("\n")) {
      if (!line.includes("t3-connect:")) continue;
      let event;
      try { event = JSON.parse(line); } catch { continue; }
      const fields = event?.fields;
      if (event?.target !== "t3_connect::environment" || fields?.trace_id !== trace) continue;
      const stage = messages.get(fields.message);
      if (!stage) continue;
      const current = fields.open_id;
      if (event.level !== "DEBUG" || typeof current !== "string" || !/^[0-9a-f]{32}$/u.test(current)
          || /^0+$/u.test(current) || (open && current !== open) || index >= 21) {
        valid = false;
        break;
      }
      open = current;
      let step = stage;
      if (stage === "health") {
        if (counts.prepared || counts.verified || fields.attempt !== index + 1 || fields.attempt > 19
            || !["TunnelDown", "OriginUnreachable"].includes(fields.failure)) {
          valid = false;
          break;
        }
        step = fields.failure === "TunnelDown" ? "down" : "unreachable";
      } else if (counts[stage] || (stage === "verified" && !counts.prepared)) {
        valid = false;
        break;
      }
      if (index < prefix.length && prefix[index] !== step) valid = false;
      prefix[index++] = step;
      counts[step]++;
    }
    if (index < prefix.length) valid = false;
    return { ...counts, matched: Boolean(open), valid, ordered: valid && counts.verified === 1 };
  }

  return { traceparent: "00-" + trace + "-" + id().slice(-16) + "-01", read };
}
