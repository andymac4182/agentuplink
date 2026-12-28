// One isolated machine, one relay. The debug event has no request ID.
// It can only release a live connector while the selected POST is the sole
// operation in flight. Sample the log *after* both conditions become true.
export function connectorGate({ waitForReady, counters, clock = () => performance.timeOrigin + performance.now() }) {
  const waiting = new Map();
  let started;
  let armed;
  let release;
  let closed = false;
  const live = (stream) => !stream.closed && !stream.destroyed && !stream.aborted;
  const blocked = () => [...waiting.values()].find((entry) => live(entry.stream));

  function arm() {
    if (!waitForReady || !Number.isFinite(started) || closed || release) {
      armed = undefined;
      return;
    }
    const entry = blocked();
    if (entry === armed?.entry) return;
    armed = undefined;
    if (!entry || entry.at < started) return;
    const sample = counters();
    // A line that began before arming isn't a fresh probe. Re-sample
    // after the line completes, without counting it towards release.
    if (sample.partial || sample.unreadable || sample.prepared || sample.verified) return;
    armed = { entry, baseline: sample.down, at: clock() };
  }

  function finish(allow) {
    for (const { stream, gone, resolve } of waiting.values()) {
      stream.off("close", gone);
      resolve(allow && live(stream));
    }
    waiting.clear();
    armed = undefined;
  }

  function allow(entry, cause, at) {
    release = { blocked: entry.at, armed: armed?.at, released: at, cause };
    finish(true);
    return true;
  }

  return {
    // Called by the stdio bridge before it opens the connector proxy.
    wait(stream) {
      if (closed || !live(stream)) return false;
      if (release) return true;
      if (waiting.size >= 32) {
        closed = true;
        finish(false);
        return false;
      }
      const { promise, resolve } = Promise.withResolvers();
      const gone = () => {
        waiting.delete(stream);
        resolve(false);
        arm();
      };
      waiting.set(stream, { stream, gone, resolve, at: clock() });
      stream.once("close", gone);
      arm();
      return promise;
    },
    observe(start) {
      started = start;
      arm();
    },
    logChanged() {
      arm();
      if (!armed) return false;
      const { down, prepared, verified, partial, unreadable } = counters();
      if (partial || unreadable || prepared || verified || !(down > armed.baseline)) return false;
      return allow(armed.entry, "offline_probe", clock());
    },
    // The observer validates the fresh, typed control immediately before
    // calling this. A stream that arrived after the failure cannot explain it.
    afterFailure(start, sent, answered) {
      const entry = blocked();
      const at = clock();
      if (waitForReady || release || closed || !entry
          || !(start <= entry.at && entry.at <= answered && sent <= answered && answered <= at)) return false;
      return allow(entry, "typed_502", at);
    },
    evidence() {
      return release ?? { blocked: blocked()?.at, armed: armed?.at, cause: null };
    },
    close() {
      closed = true;
      finish(false);
    },
  };
}
