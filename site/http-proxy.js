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
      status.textContent = 'Neither exit node is available. The relay returns HTTP 503 before dispatch.';
    } else if (online.a && online.b) {
      status.textContent = 'Both exit nodes are online. Requests alternate between Exit node A and Exit node B. No request is replayed after dispatch.';
    } else {
      const label = online.a ? 'Exit node A' : 'Exit node B';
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
    const nextLabel = online.a && online.b ? ` Next request will use Exit node ${state.next.toUpperCase()}.` : '';
    status.textContent = `Request ${state.request} dispatched to ${label}.${nextLabel} The relay will not replay this request.`;
  });
  presence.addEventListener('change', () => applyPresence());
  controls.hidden = false;
  applyPresence();
})();

// The Envoy panel is a browser-only explanation of two distinct bearer legs.
// It never opens a tunnel, calls an issuer or sends a backend request.
(() => {
  const root = document.querySelector('.hp-envoy');
  if (!root) return;
  const scenario = root.querySelector('#hp-envoy-scenario');
  const status = root.querySelector('#hp-envoy-status');
  const backend = root.querySelector('[data-envoy-backend]');
  const host = root.querySelector('[data-envoy-host]');
  const nodes = new Map([...root.querySelectorAll('[data-envoy-node]')].map(node => [node.dataset.envoyNode, node]));
  const arrows = [...root.querySelectorAll('.hp-envoy-arrow')];
  const legs = new Map([...root.querySelectorAll('[data-envoy-leg]')].map(leg => [leg.dataset.envoyLeg, leg]));
  const relayToken = root.querySelector('.hp-envoy-token-relay');
  const workloadToken = root.querySelector('.hp-envoy-token-workload');
  const exitPresence = root.querySelector('#hp-envoy-exit-presence');
  const envoyPresence = root.querySelector('#hp-envoy-envoy-presence');
  const dispatch = root.querySelector('#hp-envoy-dispatch');
  const pathCards = [...root.querySelectorAll('[data-envoy-path]')];
  const state = { next: 0, selected: null };
  const cases = {
    orders: {
      host: 'orders.demo.internal',
      active: ['caller', 'relay', 'cloudfront', 'device', 'envoy', 'backend'],
      text: 'Orders request accepted. Envoy ext_authz returns short-lived scoped authorization for orders.demo.internal; nothing is returned to the calling client.',
    },
    reports: {
      host: 'reports.demo.internal',
      active: ['caller', 'relay', 'cloudfront', 'device', 'envoy', 'backend'],
      text: 'Reports request accepted. Envoy ext_authz returns short-lived scoped authorization for reports.demo.internal; nothing is returned to the calling client.',
    },
    denied: {
      host: 'orders.demo.internal',
      active: ['caller', 'relay'],
      stop: 'relay',
      text: 'Relay denied the request after tenant or grant validation. Its bearer was consumed; the workload bearer never left the relay.',
    },
    rejected: {
      host: 'orders.demo.internal',
      active: ['caller', 'relay', 'cloudfront', 'device', 'envoy'],
      stop: 'envoy',
      text: 'Envoy ext_authz rejected the synthetic CI workload JWT after checking issuer, signature, audience, expiry and subject policy. No backend call and no token return to the calling client.',
    },
    unavailable: {
      host: 'orders.demo.internal',
      active: ['caller', 'relay', 'cloudfront', 'device', 'envoy'],
      stop: 'backend',
      text: 'Envoy has no healthy backend for the fixed vhost. The request stops without a backend call or a token return to the calling client.',
    },
  };

  function onlineMembers() {
    return {
      exits: {
        a: !['a-offline', 'none'].includes(exitPresence.value),
        b: !['b-offline', 'none'].includes(exitPresence.value),
      },
      envoys: {
        1: !['one-offline', 'none'].includes(envoyPresence.value),
        2: !['two-offline', 'none'].includes(envoyPresence.value),
      },
    };
  }

  function availablePaths() {
    const online = onlineMembers();
    return pathCards.filter(card => online.exits[card.dataset.exitNode] && online.envoys[card.dataset.envoyBackendId]);
  }

  function updatePaths(available) {
    const availableSet = new Set(available);
    for (const card of pathCards) {
      const isAvailable = availableSet.has(card);
      card.dataset.online = String(isAvailable);
      card.classList.toggle('is-available', isAvailable);
      card.classList.toggle('is-selected', card === state.selected);
    }
  }

  function pathLabel(card) {
    return card.querySelector('strong').textContent;
  }

  function render() {
    const current = cases[scenario.value] || cases.orders;
    const available = availablePaths();
    if (state.selected && !available.includes(state.selected)) state.selected = null;
    updatePaths(available);
    const active = new Set(current.active);
    const allowed = scenario.value === 'orders' || scenario.value === 'reports';
    const stop = current.stop || (!available.length && allowed ? 'backend' : null);
    if (!available.length && allowed) active.delete('backend');
    for (const [name, node] of nodes) {
      node.classList.toggle('is-active', active.has(name));
      node.classList.toggle('is-stop', name === stop);
    }
    arrows.forEach((arrow, index) => {
      arrow.classList.toggle('is-active', active.has(current.active[index]) && active.has(current.active[index + 1]));
    });
    legs.get('relay').classList.toggle('is-active', active.has('relay'));
    legs.get('tunnel').classList.toggle('is-active', active.has('cloudfront') && active.has('device'));
    legs.get('envoy').classList.toggle('is-active', active.has('envoy'));
    relayToken.classList.add('is-consumed');
    workloadToken.classList.toggle('is-forwarded', active.has('cloudfront'));
    backend.textContent = current.host;
    host.textContent = current.host;
    const pathSummary = available.length
      ? available.length + ' of 4 paths are available. The relay round-robins across eligible paths.'
      : 'No complete exit-node to Envoy path is available. A connection failure can move before HTTP is sent, but an admitted HTTP request is never retried.';
    status.textContent = current.text + ' ' + pathSummary;
    dispatch.disabled = !available.length || !allowed;
    root.dataset.envoyOutcome = scenario.value;
    root.dataset.envoyPaths = String(available.length);
  }

  scenario.addEventListener('change', render);
  exitPresence.addEventListener('change', () => { state.next = 0; state.selected = null; render(); });
  envoyPresence.addEventListener('change', () => { state.next = 0; state.selected = null; render(); });
  dispatch.addEventListener('click', () => {
    const available = availablePaths();
    if (!available.length || !(scenario.value === 'orders' || scenario.value === 'reports')) return render();
    state.selected = available[state.next % available.length];
    state.next = (state.next + 1) % available.length;
    updatePaths(available);
    status.textContent = 'Sample request admitted on ' + pathLabel(state.selected) + '. A connection failure before HTTP is sent can move to the next path. After admission, there is no retry or replay.';
  });
  root.querySelector('.hp-envoy-controls').hidden = false;
  root.classList.add('hp-envoy-ready');
  render();
})();
