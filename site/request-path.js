// Behaviour for the request-path centerpiece on /docs/architecture.
// The markup is complete without JavaScript; this file only adds selection,
// playback and an inspector that keeps the public model visibly honest.
(() => {
  const root = document.querySelector('[data-rp]');
  if (!root) return;

  const tabs = [...root.querySelectorAll('[data-rp-protocol]')];
  const panels = [...root.querySelectorAll('[data-rp-protocol-panel]')];
  const steps = [...root.querySelectorAll('[data-rp-step]')];
  const stepButtons = steps.map(step => step.querySelector('.rp-step-button'));
  const wires = [...root.querySelectorAll('[data-rp-wire]')];
  const nodes = [...root.querySelectorAll('[data-rp-node]')];
  const packets = [...root.querySelectorAll('[data-rp-packet]')];
  const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
  const previous = root.querySelector('[data-rp-prev]');
  const next = root.querySelector('[data-rp-next]');
  const play = root.querySelector('[data-rp-play]');
  const counter = root.querySelector('[data-rp-step-count]');
  const captionPhase = root.querySelector('[data-rp-caption-phase]');
  const captionTitle = root.querySelector('[data-rp-caption-title]');
  const captionSummary = root.querySelector('[data-rp-caption-summary]');
  const captionState = root.querySelector('[data-rp-caption-state]');
  const inspector = {
    headers: root.querySelector('[data-rp-inspector-headers]'),
    selectors: root.querySelector('[data-rp-inspector-selectors]'),
    proof: root.querySelector('[data-rp-inspector-proof]'),
    forwarded: root.querySelector('[data-rp-inspector-forwarded]'),
    terminal: root.querySelector('[data-rp-inspector-terminal]'),
  };
  const nodeSteps = {
    caller: 0,
    relay: 1,
    tunnel: 2,
    'exit-a': 3,
    'exit-b': 3,
    'envoy-1': 4,
    'envoy-2': 4,
    desktop: 4,
    service: 4,
  };
  const state = { step: 0, playing: false, protocol: tabs[0] && tabs[0].dataset.rpProtocol };
  let timer = null;

  root.classList.add('rp-js');
  const controls = root.querySelector('[data-rp-controls]');
  if (controls) controls.hidden = false;

  function selectProtocol(id, focus = false) {
    const tab = tabs.find(item => item.dataset.rpProtocol === id) || tabs[0];
    if (!tab) return;
    state.protocol = tab.dataset.rpProtocol;
    for (const candidate of tabs) {
      const selected = candidate === tab;
      candidate.setAttribute('aria-selected', String(selected));
      candidate.tabIndex = selected ? 0 : -1;
    }
    for (const panel of panels) panel.hidden = panel.dataset.rpProtocolPanel !== state.protocol;
    root.dataset.rpProtocol = state.protocol;
    if (focus) tab.focus();
  }

  function activeNames(value) {
    return new Set(String(value || '').split(/\s+/).filter(Boolean));
  }

  function setStep(index, stop = true) {
    const bounded = Math.max(0, Math.min(steps.length - 1, index));
    if (stop) stopPlayback();
    state.step = bounded;
    render();
  }

  function render() {
    const item = steps[state.step];
    if (!item) return;
    const activeWires = activeNames(item.dataset.rpWires);
    const activePackets = activeNames(item.dataset.rpPackets);
    const activeNodes = new Set((item.dataset.rpNodes || '').split(/\s+/).filter(Boolean));

    // Step node names are not duplicated in the data attributes. The wire set
    // remains the source of visual truth, while this map makes the inspector
    // node focus affordance deterministic and keeps SVG classes small.
    const inferredNodes = {
      0: ['caller'],
      1: ['caller', 'relay'],
      2: ['relay', 'tunnel', 'exit-a', 'exit-b'],
      3: ['tunnel', 'exit-a', 'exit-b', 'envoy-1', 'envoy-2'],
      4: ['exit-a', 'exit-b', 'envoy-1', 'envoy-2', 'desktop', 'service'],
      5: ['service', 'envoy-1', 'envoy-2', 'exit-a', 'exit-b', 'tunnel', 'relay', 'caller'],
      6: ['relay', 'tunnel', 'exit-a', 'exit-b'],
      7: ['exit-a', 'exit-b', 'tunnel'],
    }[state.step] || [];
    for (const node of nodes) {
      const active = activeNodes.has(node.dataset.rpNode) || inferredNodes.includes(node.dataset.rpNode);
      node.classList.toggle('is-active', active);
      node.classList.toggle('is-dim', !active);
    }
    for (const wire of wires) {
      const active = activeWires.has(wire.dataset.rpWire);
      wire.classList.toggle('is-active', active);
      wire.classList.toggle('is-dim', !active);
    }
    for (const packet of packets) {
      packet.classList.toggle('is-active', !reduceMotion.matches && activePackets.has(packet.dataset.rpPacket));
    }

    for (const [index, button] of stepButtons.entries()) {
      if (!button) continue;
      if (index === state.step) button.setAttribute('aria-current', 'step');
      else button.removeAttribute('aria-current');
    }
    captionPhase.textContent = item.dataset.rpPhase;
    captionTitle.textContent = item.dataset.rpTitle;
    captionSummary.textContent = item.dataset.rpSummary;
    captionState.textContent = state.protocol ? `${state.protocol.toUpperCase()} · ${item.dataset.rpPhase.split('/')[1].trim().toLowerCase()}` : item.dataset.rpPhase;
    inspector.headers.textContent = item.dataset.rpHeaders;
    inspector.selectors.textContent = item.dataset.rpSelectors;
    inspector.proof.textContent = item.dataset.rpProof;
    inspector.forwarded.textContent = item.dataset.rpForwarded;
    inspector.terminal.textContent = item.dataset.rpTerminal;
    counter.textContent = `Step ${state.step + 1} of ${steps.length}`;
    previous.disabled = state.step === 0;
    next.disabled = state.step === steps.length - 1;
  }

  function stopPlayback() {
    if (timer) clearInterval(timer);
    timer = null;
    state.playing = false;
    if (play) {
      play.textContent = 'Play';
      play.setAttribute('aria-pressed', 'false');
      play.setAttribute('aria-label', 'Play request path');
    }
  }

  function startPlayback() {
    if (state.step >= steps.length - 1) setStep(0, false);
    state.playing = true;
    play.textContent = 'Pause';
    play.setAttribute('aria-pressed', 'true');
    play.setAttribute('aria-label', 'Pause request path');
    timer = setInterval(() => {
      if (state.step >= steps.length - 1) { stopPlayback(); render(); return; }
      state.step += 1;
      render();
    }, 4100);
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => selectProtocol(tab.dataset.rpProtocol));
    tab.addEventListener('keydown', event => {
      const movement = { ArrowRight: 1, ArrowLeft: -1, Home: -index, End: tabs.length - index - 1 }[event.key];
      if (movement === undefined) return;
      event.preventDefault();
      const nextIndex = (index + movement + tabs.length) % tabs.length;
      selectProtocol(tabs[nextIndex].dataset.rpProtocol, true);
    });
  });

  stepButtons.forEach((button, index) => button && button.addEventListener('click', () => setStep(index)));
  previous.addEventListener('click', () => setStep(state.step - 1));
  next.addEventListener('click', () => setStep(state.step + 1));
  play.addEventListener('click', () => (state.playing ? stopPlayback() : startPlayback()));

  nodes.forEach(node => {
    const choose = () => {
      const index = nodeSteps[node.dataset.rpNode];
      if (index !== undefined) setStep(index);
    };
    node.addEventListener('click', choose);
    node.addEventListener('keydown', event => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      choose();
    });
  });

  root.addEventListener('keydown', event => {
    if (event.target.closest('button, a, input, select, textarea')) return;
    if (event.key === 'ArrowRight') { event.preventDefault(); setStep(state.step + 1); }
    if (event.key === 'ArrowLeft') { event.preventDefault(); setStep(state.step - 1); }
  });

  reduceMotion.addEventListener?.('change', render);
  selectProtocol(state.protocol || 'http');
  render();
})();
