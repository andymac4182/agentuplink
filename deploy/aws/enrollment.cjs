// Operator sessions, pending invitations and device pickups belong to separate
// principals. Only the isolated local issuer can create a device credential.
'use strict';

const crypto = require('node:crypto');
const net = require('node:net');
const scrypt = require('node:util').promisify(crypto.scrypt);

const COOKIE = '__Host-uplink-admin';
const ADMIN_MS = 15 * 60_000;
const INVITE_MS = 10 * 60_000;
const MAX_PENDING = 8;
const MAX_LIVE = 16;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const NAME = /^[a-zA-Z0-9_ -]{1,32}$/;
const FINGERPRINT = /^[0-9A-F]{64}$/;
const ID = /^[a-f0-9]{64}$/;
const random = () => crypto.randomBytes(32).toString('hex');
const digest = input => crypto.createHash('sha256').update(input).digest('hex');
const isString = (s, re) => typeof s === 'string' && re.test(s);
const has = (value, ...keys) => Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));

function exchange(data) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection('/run/agentuplink-enrollment.sock');
    const fail = () => { socket.destroy(); reject(new Error('Issuer unavailable')); };
    const timer = setTimeout(fail, 14000);
    const parts = [];
    let bytes = 0;
    socket.once('close', () => clearTimeout(timer));
    socket.once('error', fail);
    socket.once('connect', () => socket.end(JSON.stringify(data) + '\n'));
    socket.on('data', part => {
      bytes += part.length;
      if (bytes > 65536) return fail();
      parts.push(part);
    });
    socket.once('end', () => {
      try {
        const result = JSON.parse(Buffer.concat(parts).toString('utf8'));
        if (!result || result.error) return fail();
        resolve(result);
      } catch { fail(); }
    });
  });
}

// The socket accepts one operation at a time. Bound simultaneous readers
// as well as writers, so two clients can submit without losing either CSR.
// Never retry a decision after handing it to the issuer.
function serializedIssuer(exchange) {
  let tail = Promise.resolve(), waiting = 0;
  return async data => {
    if (waiting >= MAX_LIVE) throw new Error('Issuer busy');
    ++waiting;
    const deadline = Date.now() + 3000;
    const work = tail.then(() => {
      if (Date.now() > deadline) throw new Error('Issuer busy');
      return exchange(data);
    });
    tail = work.catch(() => {});
    try { return await work; }
    finally { --waiting; }
  };
}

function createEnrollment({domain, reply, readBody, dispatch, admitted, now, config}) {
  const {edge, service, group, salt, verifier} = config;
  const issue = serializedIssuer(config.issue || exchange);
  if (!isString(edge, /^[a-z0-9]{3,63}\.cloudfront\.net$/) ||
      !isString(group, UUID) || !isString(service, UUID) || group === service ||
      !isString(salt, /^[a-f0-9]{32}$/) || !isString(verifier, ID)) {
    throw new Error('Invalid enrollment settings');
  }
  const sessions = new Map();
  const devices = new Map();
  let checking = false, hydrated = false, busy = false, tests = 0;
  function getSession(req) {
    const cookie = (req.headers.cookie || '').split(/; */).find(v => v.startsWith(COOKIE + '='));
    return sessions.get(cookie?.slice(COOKIE.length + 1));
  }
  function setCookie(res, id) {
    res.setHeader('Set-Cookie', COOKIE + '=' + id + '; Path=/; Max-Age=' +
      (id ? ADMIN_MS / 1000 : 0) + '; Secure; HttpOnly; SameSite=Strict');
  }
  function retire(d, phase) {
    d.phase = phase;
    d.discard = now() + 60_000;
    delete d.invite;
    delete d.csr;
    delete d.certificate;
  }
  function expire() {
    for (const [id, s] of sessions) if (s.until <= now()) sessions.delete(id);
    for (const [id, d] of devices) {
      if (!d.discard && d.phase !== 'issuing' && d.expires_at * 1000 <= now()) retire(d, 'expired');
      if (d.discard <= now()) devices.delete(id);
      if (d.collectUntil <= now()) {
        delete d.certificate;
        delete d.claim;
      }
    }
  }
  function active() { return [...devices.values()].filter(d => !d.discard); }

  // On restart, never restore an invitation, claim, CSR or operator session.
  // Only the issuer's durable public decision receipts can restore a target.
  async function restore() {
    if (hydrated) return;
    const {clients} = await issue({kind: 'inventory'});
    if (!Array.isArray(clients) || clients.length > MAX_LIVE) throw new Error('Invalid inventory');
    for (const {device, name, grouped, phase, expires_at} of clients) {
      if (!isString(device, UUID) || !isString(name, NAME) || typeof grouped !== 'boolean' ||
          !['active', 'uncertain'].includes(phase) || !Number.isSafeInteger(expires_at)) {
        throw new Error('Invalid enrollment receipt');
      }
      devices.set(device, {device, name, grouped, phase, expires_at});
    }
    hydrated = true;
  }
  function view(s) {
    if (!s) return {state: 'signed_out'};
    return {state: 'ready', edge, service, group, csrf: s.csrf,
      expires_in: Math.ceil((s.until - now()) / 1000),
      clients: [...devices.values()].map(({device, name, grouped, phase, expires_at, fingerprint, claim}) => ({
        device, name, grouped, phase, expires_at,
        ...(phase === 'invited' && claim ? {claimed: true} : {}),
        ...(phase === 'pending' ? {fingerprint, code: fingerprint.slice(0, 4) + '-' + fingerprint.slice(4, 8)} : {}),
      })),
    };
  }

  async function handle(req, res) {
    const send = (status, data) => reply(res, status, data);
    const fail = (status, error) => send(status, {error});
    const ok = () => send(200, {ok: true});
    const action = req.url.slice('/api/enroll/'.length);
    const guest = ['claim', 'submit', 'collect'].includes(action);
    const ip = req.socket.remoteAddress;
    expire();
    if (req.method === 'GET' && action === 'state') return send(200, view(getSession(req)));
    if (req.method !== 'POST') return fail(404, 'Unknown request');
    const origin = req.headers.origin;
    if (guest ? origin !== undefined || req.headers.cookie || req.headers['sec-fetch-site']
              : origin !== 'https://' + domain) return fail(403, 'Wrong origin');
    let data;
    try { data = await readBody(req, action === 'submit' ? 4096 : 999); }
    catch { return fail(400, 'Invalid request'); }
    expire();
    const s = getSession(req);
    if (action === 'login') {
      if (!has(data, 'password') || typeof data.password !== 'string' ||
          data.password.length > 128 || !data.password) return fail(401, 'Sign-in failed');
      if (checking || sessions.size >= 16 || !admitted(ip, 'login', 6) ||
          !admitted('*', 'login', 24)) return fail(429, 'Try again later');
      checking = true;
      try {
        const key = await scrypt(data.password, Buffer.from(salt, 'hex'), 32);
        const valid = crypto.timingSafeEqual(key, Buffer.from(verifier, 'hex'));
        key.fill(0);
        if (!valid) return fail(401, 'Sign-in failed');
        await restore();
        if (s) sessions.delete(s.id);
        const admin = {id: random(), csrf: random(), until: now() + ADMIN_MS};
        sessions.set(admin.id, admin);
        setCookie(res, admin.id);
        return send(200, view(admin));
      } finally { checking = false; }
    }
    if (guest) {
      if (action === 'claim') {
        if (!admitted(ip, 'claim', 16) || !admitted('*', 'claim', 90)) return fail(429, 'Try later');
        if (!has(data, 'invitation') || !isString(data.invitation, /^[A-F0-9]{24}$/)) {
          return fail(400, 'Invalid invitation');
        }
        const hash = digest(data.invitation);
        const d = active().find(item => item.phase === 'invited' && item.invite === hash);
        if (!d) return fail(403, 'Invitation unavailable');
        // Consume synchronously, before returning the independent pickup secret.
        delete d.invite;
        const claim = random();
        d.claim = digest(claim);
        return send(200, {device: d.device, group: d.grouped ? group : null, service, edge,
          expires_at: d.expires_at, claim});
      }
      if (!isString(data.claim, ID)) return fail(403, 'Request unavailable');
      const id = digest(data.claim);
      const d = [...devices.values()].find(d => d.claim === id);
      if (!d) return fail(403, 'Request unavailable');
      if (action === 'collect') {
        if (!has(data, 'claim')) return fail(400, 'Invalid request');
        if (!admitted(ip, 'collect', 360)) return fail(429, 'Try later');
        return send(200, {phase: d.phase, ...(d.phase === 'active' ? {certificate: d.certificate} : {})});
      }
      if (!has(data, 'claim', 'csr') || typeof data.csr !== 'string' || data.csr.length > 3072) {
        return fail(400, 'Invalid signing request');
      }
      if (d.phase !== 'invited' || d.submitting) return fail(409, 'Already submitted');
      d.submitting = true;
      try {
        const {fingerprint} = await issue({kind: 'inspect', device: d.device, csr: data.csr});
        expire();
        if (d.phase !== 'invited' || !isString(fingerprint, FINGERPRINT)) throw new Error('Invalid CSR');
        d.csr = data.csr;
        d.fingerprint = fingerprint;
        d.phase = 'pending';
        return ok();
      } catch {
        if (d.phase === 'invited') retire(d, 'denied');
        return fail(400, 'Request rejected. Ask for a new invitation.');
      } finally { d.submitting = false; }
    }
    if (!s) return fail(401, 'Sign in first');
    if (req.headers['x-enroll-csrf'] !== s.csrf) return fail(403, 'Request rejected');
    if (action === 'logout' && has(data)) {
      sessions.delete(s.id);
      setCookie(res, '');
      return ok();
    }
    if (action === 'invite') {
      if (!has(data, 'name', 'grouped') || !isString(data.name, NAME) ||
          !data.name.trim() || typeof data.grouped !== 'boolean') return fail(400, 'Check the client name');
      const live = active();
      if (live.length >= MAX_LIVE || live.filter(d => ['invited', 'pending'].includes(d.phase)).length >= MAX_PENDING ||
          !admitted(s.id, 'invite', 12) || !admitted('*', 'invite', 24)) {
        return fail(429, 'Too many invitations');
      }
      const device = crypto.randomUUID();
      const invitation = crypto.randomBytes(12).toString('hex').toUpperCase();
      const expires_at = Math.floor((now() + INVITE_MS) / 1000);
      devices.set(device, {device, name: data.name.trim(), grouped: data.grouped, phase: 'invited',
        expires_at, invite: digest(invitation)});
      return send(200, {device, invitation: invitation.match(/.{4}/g).join('-'), expires_at});
    }

    const d = devices.get(data.device);
    if (action === 'test') {
      const direct = has(data, 'device') && d?.phase === 'active';
      const grouped = has(data, 'group') && data.group === group &&
        active().some(d => d.phase === 'active' && d.grouped);
      if (!direct && !grouped) return fail(404, 'No matching client');
      if (tests >= 3 || !admitted(s.id, 'test', 45) || !admitted('*', 'test', 90)) return fail(429, 'Try later');
      ++tests;
      try {
        const selector = direct ? {device: d.device} : {group};
        const {token} = await issue({kind: 'token', ...selector});
        expire();
        if (sessions.get(s.id) !== s || (direct && d.phase !== 'active') ||
            typeof token !== 'string' || !token) return fail(403, 'Request unavailable');
        const response = await dispatch(domain, token, {...selector, service}, '/status?detail=1');
        expire();
        if (sessions.get(s.id) !== s) return fail(401, 'Sign in first');
        return send(200, response);
      } finally { --tests; }
    }
    if (!d) return fail(404, 'Unknown client');
    if (action === 'deny' && has(data, 'device')) {
      if (!['invited', 'pending'].includes(d.phase)) return fail(409, 'Request unavailable');
      retire(d, 'denied');
      return ok();
    }
    if (busy) return fail(409, 'A decision is in progress');
    if (action === 'approve') {
      if (!has(data, 'device', 'fingerprint') || d.phase !== 'pending' ||
          d.fingerprint !== data.fingerprint) return fail(409, 'Check the fingerprint');
      // Only this transition can dispatch an issuance. An uncertain reply
      // leaves the ID blocked until revocation, even after a browser retry.
      d.phase = 'issuing';
      busy = true;
      try {
        const result = await issue({kind: 'approve', device: d.device, name: d.name, grouped: d.grouped,
          csr: d.csr, fingerprint: d.fingerprint, deadline: d.expires_at});
        if (!result.certificate || typeof result.certificate !== 'string' ||
            !Number.isSafeInteger(result.expires_at) || result.expires_at * 1000 <= now() ||
            result.expires_at * 1000 > now() + 3600_000) throw new Error('No usable result');
        d.phase = 'active';
        d.certificate = result.certificate;
        d.collectUntil = now() + 5 * 60_000;
        d.expires_at = result.expires_at;
        return ok();
      } catch {
        d.phase = 'uncertain';
        d.expires_at = Math.ceil(now() / 1000) + 3600;
        return fail(503, 'Issuance uncertain. Revoke this client before starting again.');
      } finally {
        delete d.csr;
        busy = false;
      }
    }
    if (action === 'revoke' && has(data, 'device')) {
      if (!['active', 'uncertain'].includes(d.phase)) return fail(409, 'Request unavailable');
      busy = true;
      d.phase = 'uncertain';
      try {
        const result = await issue({kind: 'revoke', device: d.device});
        if (!result.ok) throw new Error('No confirmation');
        retire(d, 'revoked');
        return ok();
      } catch {
        return fail(503, 'Revocation could not be confirmed');
      } finally { busy = false; }
    }
    return fail(400, 'Invalid request');
  }
  return {handle, expire};
}

module.exports = {createEnrollment};
