// Check the same request at release and in the final report. The body
// identifies the failure, but the relay already decided it by the headers.
export function heldFailure(blocked, { sent, headersAt, answered }, released) {
  return Number.isFinite(headersAt) && blocked <= headersAt && sent <= headersAt
    && headersAt <= answered && answered <= released;
}

// The selected POST must still be in flight, with a real connector
// stream blocked, when its own ordered health wait reaches the log.
export function connectorGate({ waitForReady, counters, clock = () => performance.timeOrigin + performance.now() }) {
  const waiting = new Map();
  let active;
  let armed;
  let release;
  let closed = false;
  const live = (stream) => !stream.closed && !stream.destroyed && !stream.aborted;
  const blocked = () => [...waiting.values()].find((entry) => live(entry.stream));

  function arm() {
    if (!waitForReady || !active || closed || release) {
      armed = undefined;
      return;
    }
    const entry = blocked();
    if (entry && entry === armed?.entry && active.trace === armed.trace) return;
    armed = undefined;
    if (!entry || !(entry.at >= active.started)) return;
    const sample = counters(active.trace);
    // A line that began before arming isn't a fresh probe. Re-sample
    // after the line completes, without counting it towards release.
    if (!sample.valid || sample.partial || sample.unreadable || sample.prepared || sample.verified) return;
    armed = { entry, trace: active.trace, baseline: sample.down, at: clock() };
  }

  function fresh(candidate) {
    if (!candidate || candidate !== armed || !live(candidate.entry.stream)) return false;
    const sample = counters(candidate.trace);
    return sample.valid && sample.matched && !sample.partial && !sample.unreadable
      && !sample.prepared && !sample.verified && sample.down > candidate.baseline;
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
    observe(selected) {
      active = selected;
      arm();
    },
    async logChanged() {
      arm();
      const candidate = armed;
      if (candidate?.checking || !fresh(candidate)) return false;
      candidate.checking = true;
      try {
        // A retry, an early Connected, a replacement link or a different
        // open_id can arrive during the browser round trip. Recheck both
        // sources and release in a single turn.
        if (!await active.refresh() || !fresh(candidate)) return false;
        return allow(candidate.entry, "offline_probe", clock());
      } finally {
        candidate.checking = false;
      }
    },
    // The observer validates the fresh, typed control immediately before
    // calling this. A stream that arrived after the failure cannot explain it.
    afterFailure(start, attempt) {
      const entry = blocked();
      const at = clock();
      if (waitForReady || release || closed || !entry
          || !(start <= entry.at && heldFailure(entry.at, attempt, at))) return false;
      return allow(entry, "typed_502", at);
    },
    evidence() {
      return release ?? { blocked: blocked()?.at, armed: armed?.at, cause: null };
    },
    close() {
      closed = true;
      active = undefined;
      finish(false);
    },
  };
}
