// The switch on /docs/t3-connect between the two sets of names in the diagram.
// It holds no names: build-t3-connect.cjs writes T3's into data-theirs, beside
// the text it replaces. architecture.js runs the rest of the diagram. Without
// JavaScript the diagram keeps Agent Uplink's names, and each step says in
// words what does the same job in T3's own setup.
(() => {
  const root = document.querySelector('[data-tc]');
  const figure = root && root.querySelector('.ax-figure');
  if (!figure) return;
  const el = (tag, props, ...children) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children);
    return node;
  };
  const texts = [...root.querySelectorAll('[data-theirs]')].map(node => ({ node, ours: node.textContent, theirs: node.dataset.theirs }));
  const parts = [...root.querySelectorAll('[data-name-theirs]')];
  const show = theirs => {
    for (const text of texts) text.node.textContent = theirs ? text.theirs : text.ours;
    for (const part of parts) part.setAttribute('aria-label', `${theirs ? part.dataset.nameTheirs : part.dataset.name}. Show details`);
    root.classList.toggle('tc-view-theirs', theirs);
    ours.setAttribute('aria-pressed', String(!theirs));
    others.setAttribute('aria-pressed', String(theirs));
  };
  const button = (label, theirs) => {
    const node = el('button', { type: 'button', className: 'tc-btn', textContent: label });
    node.addEventListener('click', () => show(theirs));
    return node;
  };
  const ours = button('Agent Uplink', false);
  const others = button('T3\'s own setup', true);
  const label = el('span', { className: 'tc-switch-label', id: 'tc-switch-label', textContent: 'Show the parts in' });
  const group = el('div', { className: 'tc-switch' }, label, ours, others);
  group.setAttribute('role', 'group');
  group.setAttribute('aria-labelledby', label.id);
  figure.prepend(group);
  show(false);
})();
