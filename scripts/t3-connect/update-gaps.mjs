// A listener in front of a stopped relay is a synthetic fixture. The cluster
// runner never installs it. Keep that distinction in every saved result.
export function reconnectContext({ held, cluster }) {
  return { measurement: "reconnect", heldByTestListener: Boolean(held && !cluster) };
}

// Longest observed silence, including the two edges of a sample window.
// A gap without a success on both sides is only a lower bound.
export function longestSilence(samples, start, stop, end) {
  let from = start;
  let to = start;
  let previous = start;
  for (const at of [...samples, end]) {
    if (at - previous > to - from) [from, to] = [previous, at];
    previous = at;
  }
  const seconds = (ms) => Number((ms / 1000).toFixed(2));
  return {
    from: seconds(from - stop),
    to: seconds(to - stop),
    seconds: seconds(to - from),
    lowerBound: (from === start && samples[0] !== start) || (to === end && samples.at(-1) !== end),
  };
}
