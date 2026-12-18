'use strict';

(() => {
  const plan = document.querySelector('[data-traffic]');
  if (!plan) return;
  const find = name => plan.querySelector(`[data-${name}]`);
  const exits = find('exits');
  const rate = find('rps');
  const rtt = find('rtt');
  const profile = find('profile');
  const measured = document.querySelectorAll('.load-results [data-result]');
  const breakdowns = document.querySelectorAll('.load-results [data-breakdown]');
  const hint = document.querySelector('[data-select-hint]');
  if (hint) hint.hidden = false;
  for (const row of measured) {
    const label = row.querySelector('th');
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label.textContent;
    button.addEventListener('click', () => {
      profile.value = row.dataset.result;
      estimate();
    });
    label.replaceChildren(button);
  }
  // Body bytes in the same directions as PROFILES in scripts/http-load.py.
  const sizes = {
    small: [0, 256],
    medium: [65536, 65536],
    upload: [1048576, 256],
    download: [0, 4194304],
  };
  const number = new Intl.NumberFormat('en-US', {maximumFractionDigits: 2});
  function bandwidth(bytes) {
    const bits = bytes * 8;
    if (bits === 0) return '0 bit/s';
    const [scale, unit] = bits >= 1e9 ? [1e9, 'Gbit/s'] : bits >= 1e6 ? [1e6, 'Mbit/s'] : [1e3, 'kbit/s'];
    return number.format(bits / scale) + ' ' + unit;
  }
  function volume(bytes) {
    if (bytes < 1) return 'less than 1 B';
    const unit = bytes >= 2 ** 30 ? 3 : bytes >= 2 ** 20 ? 2 : bytes >= 1024 ? 1 : 0;
    return number.format(bytes / 1024 ** unit) + ' ' + ['B', 'KiB', 'MiB', 'GiB'][unit];
  }
  function hashRate(bytes) {
    return bytes < 2 ** 20 ? volume(bytes) + '/s' : number.format(bytes / 2 ** 20) + ' MiB/s';
  }
  function estimate() {
    for (const row of measured) {
      const selected = row.dataset.result === profile.value;
      row.querySelector('button').setAttribute('aria-pressed', String(selected));
      if (selected) row.setAttribute('aria-current', 'true');
      else row.removeAttribute('aria-current');
    }
    for (const series of breakdowns) series.hidden = series.dataset.breakdown !== profile.value;
    const valid = exits.validity.valid && rate.validity.valid && rtt.validity.valid;
    find('invalid').hidden = valid;
    find('estimate').hidden = !valid;
    if (!valid) return;
    const nodes = exits.valueAsNumber;
    const perExit = rate.valueAsNumber;
    const total = perExit * nodes;
    const [request, reply] = sizes[profile.value];
    find('total').textContent = number.format(total) + ' req/s';
    find('up').textContent = bandwidth(request * perExit);
    find('down').textContent = bandwidth(reply * perExit);
    const ms = rtt.valueAsNumber;
    const calls = perExit * ms / 1000;
    const directions = request
      ? `receive ${volume(request * calls)} and send ${volume(reply * calls)}`
      : `send ${volume(reply * calls)} in replies`;
    const concurrent = Math.ceil(calls);
    const needed = concurrent === 1 ? '1 request' : number.format(concurrent) + ' requests';
    find('flight').textContent = `In one ${number.format(ms)} ms round trip, each exit would ${directions} on average. Allow for at least ${needed} in flight per exit, before service time.`;
    // Compare body demand with the upper bounds across all active HTTP
    // streams. Credit is shared, and smaller queues can lower these limits.
    const credit = find('credit');
    const responseCredit = 2560 * 1024;
    const requestCredit = 64 * 128 * 1024;
    function creditRate(bytes, body) {
      // One allowance per round trip. Never multiply a single exit's
      // budget by the number of peers, caller connections or sockets.
      return number.format(bytes * 1000 / (ms * body));
    }
    const limits = [];
    if (concurrent > 64) limits.push('The target exceeds the limit of 64 active streams per exit.');
    if (reply * calls > responseCredit) {
      limits.push('Replies would exceed the 2.5 MiB of response credit shared by streams on one exit.',
        `Moving that many bytes per round trip corresponds to about ${creditRate(responseCredit, reply)} replies/s per exit before overhead.`);
    } else if (request * calls > requestCredit) {
      limits.push('Uploads would exceed 8 MiB of request credit, even with all 64 streams using 128 KiB each.',
        `Moving that many bytes per round trip corresponds to about ${creditRate(requestCredit, request)} uploads/s per exit before overhead.`);
    }
    credit.hidden = !limits.length;
    credit.textContent = limits.join(' ');
    // Count bodies once at the receiving end, before framing and retries.
    find('replay').textContent = `For replay checks, the relay would hash ${hashRate(reply * total)} of replies across the group.`
      + (request ? ` Each exit would hash ${hashRate(request * perExit)} of uploads.` : '');
    find('failover').textContent = nodes === 1
      ? 'If this exit goes offline, the group has no remaining route.'
      : `If one exit goes offline, each remaining exit would need to handle ${number.format(Math.ceil(total / (nodes - 1)))} req/s to keep up. Test that rate separately.`;
  }
  plan.addEventListener('input', estimate);
  window.addEventListener('pageshow', estimate);
  estimate();
  plan.hidden = false;
})();

(() => {
  const root = document.querySelector('[data-rollout]');
  if (!root) return;
  const envoy = root.querySelector('[data-envoy]');
  const gateway = root.querySelector('[data-gateway]');
  const progress = root.querySelector('progress');
  const status = root.querySelector('output');
  const checks = [...root.querySelectorAll('[data-check]')];

  function update() {
    gateway.hidden = !envoy.checked;
    gateway.disabled = !envoy.checked;
    const active = checks.filter(input => !input.matches(':disabled'));
    progress.max = active.length;
    progress.value = active.filter(input => input.checked).length;
    const remaining = progress.max - progress.value;
    status.textContent = remaining === 0
      ? 'All checks marked. Review the evidence with your operator.'
      : `${progress.value} of ${progress.max} checked`;
  }

  function clear() {
    for (const check of checks) check.checked = false;
    update();
  }

  root.querySelector('[data-clear]').addEventListener('click', clear);
  root.addEventListener('change', event => {
    if (event.target === envoy && !envoy.checked) {
      for (const check of gateway.querySelectorAll('input')) check.checked = false;
    }
    update();
  });
  envoy.checked = false;
  clear();
  root.querySelector('.rollout-tools').hidden = false;
  root.querySelector('.rollout-meter').hidden = false;
  window.addEventListener('pageshow', update);
})();
