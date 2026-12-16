// Progressively enhance the diagram. The page never sends an HTTP proxy
// request, reads a credential or puts the sample curl command in the URL.
(() => {
  const root = document.querySelector('.hp');
  if (!root) return;
  const el = selector => root.querySelector(selector);
  const all = selector => [...root.querySelectorAll(selector)];
  const steps = all('.hp-step');
  const shortcuts = all('.hp-progress button');
  const nodes = new Map(all('[data-node]').map(node => [node.dataset.node, node]));
  const scenario = el('#hp-scenario');
  const play = el('.hp-play');
  const back = el('.hp-prev');
  const next = el('.hp-next');
  const stops = all('[data-stop]');
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  const state = { index: 0, end: steps.length - 1, timer: null };

  function pause() {
    clearTimeout(state.timer);
    state.timer = null;
    play.textContent = 'Play';
  }

  function display(index, updateHash = true) {
    const i = state.index = Math.min(state.end, Math.max(0, index));
    const step = steps[i];
    const refusal = stops.find(s => s.dataset.stop === scenario.value && step.contains(s));
    const path = (refusal?.dataset.path || step.dataset.path).split(' ');
    const last = i === state.end;
    if (last) pause();

    steps.forEach((item, n) => { item.hidden = n !== i; });
    stops.forEach(item => { item.hidden = item !== refusal; });
    step.querySelector('.hp-story h3 + p').hidden = Boolean(refusal);
    shortcuts.forEach((button, n) => {
      button.disabled = n > state.end;
      if (n === i) button.setAttribute('aria-current', 'step');
      else button.removeAttribute('aria-current');
      button.classList.toggle('hp-done', n < i);
    });
    back.disabled = i === 0;
    next.textContent = last ? 'Restart' : 'Next →';
    root.classList.toggle('hp-blocked', Boolean(refusal));
    root.classList.toggle('hp-return', i === steps.length - 1);
    for (const [id, node] of nodes) {
      node.classList.toggle('hp-active', path.includes(id));
      node.classList.toggle('hp-halt', Boolean(refusal) && id === path.at(-1));
    }
    for (const wire of all('[data-wire]')) {
      const [from, to] = wire.dataset.wire.split(' ');
      const a = path.indexOf(from);
      const b = path.indexOf(to);
      const active = a >= 0 && b >= 0 && Math.abs(a - b) === 1;
      wire.classList.toggle('hp-active', active);
      wire.classList.toggle('hp-reverse', active && a > b);
      // Give consecutive legs of a single transfer staggered start times.
      const packet = wire.querySelector('i');
      packet.getAnimations().forEach(animation => animation.cancel());
      if (active && !motion.matches) {
        const axis = wire.offsetWidth < wire.offsetHeight ? 'Y' : 'X';
        const distance = (axis === 'X' ? wire.offsetWidth : wire.offsetHeight) - 7;
        const shift = n => ({ transform: `translate${axis}(${n}px)`, opacity: 1 });
        const frames = [shift(0), shift(distance)];
        packet.animate(a > b ? frames.reverse() : frames, { duration: 460, delay: 430 * Math.min(a, b), easing: 'ease-in-out' });
      }
    }
    const names = path.map(id => nodes.get(id).querySelector('strong').textContent);
    el('.hp-caption').textContent = (refusal ? 'Stopped · ' : '') + names.join(' → ');
    el('.hp-status').textContent = `Step ${i + 1}. ${refusal ? refusal.querySelector('strong').textContent : step.querySelector('h3').textContent}`;
    if (updateHash) {
      const hash = new URLSearchParams({ step: i + 1 });
      if (scenario.value !== 'ok') hash.set('scenario', scenario.value);
      history.replaceState(null, '', '#' + hash);
    }
  }

  function changeScenario(index, updateHash = true) {
    const stop = stops.find(s => s.dataset.stop === scenario.value);
    state.end = stop ? steps.indexOf(stop.closest('.hp-step')) : steps.length - 1;
    display(index ?? (stop ? state.end : 0), updateHash);
  }

  function restore() {
    pause();
    const data = new URLSearchParams(location.hash.slice(1));
    const scenarioId = data.get('scenario');
    scenario.value = stops.some(s => s.dataset.stop === scenarioId) ? scenarioId : 'ok';
    const number = Number(data.get('step'));
    changeScenario(Number.isSafeInteger(number) && number > 0 ? number - 1 : undefined, false);
  }

  function advance() {
    display(state.index + 1);
    if (state.index < state.end) state.timer = setTimeout(advance, 9000);
  }
  play.addEventListener('click', () => {
    if (state.timer !== null) return pause();
    if (state.index === state.end) display(0);
    play.textContent = 'Pause';
    state.timer = setTimeout(advance, 9000);
  });
  document.addEventListener('visibilitychange', () => { if (document.hidden) pause(); });
  back.addEventListener('click', () => { pause(); display(state.index - 1); });
  next.addEventListener('click', () => { pause(); display(state.index === state.end ? 0 : state.index + 1); });
  scenario.addEventListener('change', () => { pause(); changeScenario(); });
  shortcuts.forEach((btn, i) => {
    btn.addEventListener('click', () => { pause(); display(i); });
    btn.addEventListener('keydown', event => {
      const target = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: state.end }[event.key];
      if (!Number.isInteger(target)) return;
      event.preventDefault();
      pause();
      display(target);
      shortcuts[state.index].focus();
    });
  });
  window.addEventListener('hashchange', restore);
  restore();
  el('.hp-bar').hidden = false;
  el('.hp-progress').hidden = false;
  root.classList.add('hp-ready');

  const copy = document.querySelector('.hp-command button');
  if (navigator.clipboard && copy) {
    const sample = document.querySelector('.hp-command code');
    let reset;
    copy.hidden = false;
    copy.addEventListener('click', async () => {
      clearTimeout(reset);
      try {
        await navigator.clipboard.writeText(sample.textContent);
        copy.textContent = 'Copied';
      } catch {
        const selection = window.getSelection();
        selection.selectAllChildren(sample);
        copy.textContent = 'Select and copy';
      }
      reset = setTimeout(() => { copy.textContent = 'Copy curl'; }, 2400);
    });
  }
})();

// The active-active panel is a local simulation. It never opens a tunnel or
// sends the sample request. Its static outcome list remains visible without JS.
(() => {
  const root = document.querySelector('.hp-ha');
  if (!root) return;
  const controls = root.querySelector('.hp-ha-controls');
  const presence = root.querySelector('#hp-ha-presence');
  const send = root.querySelector('.hp-ha-send');
  const status = root.querySelector('.hp-ha-status');
  const link = root.querySelector('.hp-ha-link');
  const members = new Map([...root.querySelectorAll('[data-member]')].map(member => [member.dataset.member, member]));
  const state = { request: 0, next: 'a' };

  function onlineMembers() {
    return {
      a: presence.value !== 'a-offline' && presence.value !== 'none',
      b: presence.value !== 'b-offline' && presence.value !== 'none',
    };
  }

  function applyPresence(reset = true) {
    const online = onlineMembers();
    if (reset) {
      state.request = 0;
      state.next = online.a ? 'a' : online.b ? 'b' : null;
    }
    for (const [key, member] of members) {
      const available = online[key];
      member.dataset.online = String(available);
      member.classList.remove('is-selected');
      member.querySelector('.hp-ha-member-state').textContent = available ? 'Online' : 'Offline';
    }
    link.classList.toggle('is-active', online.a || online.b);
    send.disabled = !online.a && !online.b;
    if (!online.a && !online.b) {
      status.textContent = 'Neither client is available. The relay returns HTTP 503 before dispatch.';
    } else if (online.a && online.b) {
      status.textContent = 'Both clients are online. Requests alternate between Client A and Client B. No request is replayed after dispatch.';
    } else {
      const label = online.a ? 'Client A' : 'Client B';
      status.textContent = `${label} is the only online member. It will handle the next request. No request is replayed after dispatch.`;
    }
  }

  send.addEventListener('click', () => {
    const online = onlineMembers();
    if (!online.a && !online.b) return applyPresence(false);
    const selected = online.a && online.b ? state.next : online.a ? 'a' : 'b';
    const member = members.get(selected);
    state.request += 1;
    state.next = online.a && online.b ? (selected === 'a' ? 'b' : 'a') : selected;
    for (const [key, item] of members) item.classList.toggle('is-selected', key === selected);
    const label = member.querySelector('strong').textContent;
    const nextLabel = online.a && online.b ? ` Next request will use Client ${state.next.toUpperCase()}.` : '';
    status.textContent = `Request ${state.request} dispatched to ${label}.${nextLabel} The relay will not replay this request.`;
  });
  presence.addEventListener('change', () => applyPresence());
  controls.hidden = false;
  applyPresence();
})();
