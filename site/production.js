'use strict';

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
