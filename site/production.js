'use strict';

(() => {
  const plan = document.querySelector('[data-traffic]');
  if (!plan) return;
  const find = name => plan.querySelector(`[data-${name}]`);
  const exits = find('exits');
  const rate = find('rps');
  const profile = find('profile');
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
  function estimate() {
    const valid = exits.validity.valid && rate.validity.valid;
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
