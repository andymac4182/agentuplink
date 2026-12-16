// The tenant-routing page is a local simulation. It never reads a credential
// or makes a network request.
(() => {
  const root = document.querySelector('.tr');
  if (!root) return;

  const controls = root.querySelector('[data-tr-controls]');
  const select = root.querySelector('#tr-scenario');
  const status = root.querySelector('[data-tr-status]');
  const path = root.querySelector('.tr-path[data-tr-path]');
  const cases = [...root.querySelectorAll('[data-tr-case]')];
  if (!controls || !select || !status || !path || cases.length === 0) return;

  const allowed = new Set(cases.map(item => item.dataset.trCase));
  const fromHash = () => {
    const value = new URLSearchParams(location.hash.slice(1)).get('case');
    return allowed.has(value) ? value : cases[0].dataset.trCase;
  };

  function show(value, updateHash = true) {
    const selected = allowed.has(value) ? value : cases[0].dataset.trCase;
    select.value = selected;
    for (const item of cases) {
      const active = item.dataset.trCase === selected;
      item.hidden = !active;
      item.toggleAttribute('data-active', active);
    }
    const active = root.querySelector('[data-tr-case="' + selected + '"]');
    status.textContent = active.querySelector('.tr-case-label').textContent;
    path.textContent = active.dataset.trPath;
    root.dataset.trScenario = selected;
    if (updateHash) history.replaceState(null, '', '#case=' + selected);
  }

  controls.hidden = false;
  select.addEventListener('change', () => show(select.value));
  addEventListener('hashchange', () => show(fromHash(), false));
  show(fromHash(), false);
})();
