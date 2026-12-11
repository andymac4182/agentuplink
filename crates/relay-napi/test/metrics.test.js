'use strict'
// An embedded relay opens no metrics listener: the host scrapes it with
// `relay.metrics()` and serves the text on a private route of its own.  The
// stand-in's metrics router stands for the relay's (`GET /metrics` only);
// the scrape, its bound and its refusals are the addon's.

const assert = require('node:assert')
const http = require('node:http')
const { test, after } = require('node:test')
const { startHost, connect } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

test('metrics() resolves with the text of one scrape', async () => {
  await ready
  host.bench.metricsAnswer('small')
  const text = await host.relay.metrics()
  assert.strictEqual(typeof text, 'string')
  assert.match(text, /^# TYPE bench_relay_ready gauge\nbench_relay_ready 1\n$/)
})

test('the scrape is not reachable through the routes the host forwards', async () => {
  await ready
  const client = connect(host.port)
  client.socket.write('GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n')
  const response = await client.response()
  assert.strictEqual(response.status, 404)
  assert.doesNotMatch(response.body.toString(), /bench_relay_ready/)
  client.socket.destroy()
})

test('a host serves it on a private route of its own, as documented', async () => {
  await ready
  host.bench.metricsAnswer('small')
  // The documented mounting: a separate listener on a private address.
  const internal = http.createServer(async (req, res) => {
    if (req.method !== 'GET' || req.url !== '/metrics') return res.writeHead(404).end()
    try {
      const text = await host.relay.metrics()
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' }).end(text)
    } catch {
      res.writeHead(503, { 'retry-after': '1' }).end()
    }
  })
  await new Promise((resolve) => internal.listen(0, '127.0.0.1', resolve))
  try {
    const client = connect(internal.address().port)
    client.socket.write('GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n')
    const response = await client.response()
    assert.strictEqual(response.status, 200)
    assert.match(response.body.toString(), /bench_relay_ready 1/)
    host.bench.metricsAnswer('busy')
    const busy = connect(internal.address().port)
    busy.socket.write('GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n')
    assert.strictEqual((await busy.response()).status, 503)
  } finally {
    internal.closeAllConnections()
    await new Promise((resolve) => internal.close(resolve))
  }
})

test('a scrape the relay refuses rejects with the relay\'s reason', async () => {
  await ready
  host.bench.metricsAnswer('busy')
  await assert.rejects(host.relay.metrics(), /the relay's metrics are unavailable: scrape in progress$/)
})

test('more metrics text than the bound is refused, not returned', async () => {
  await ready
  host.bench.metricsAnswer('oversized')
  await assert.rejects(host.relay.metrics(), /could not be read within 1048576 bytes/)
  host.bench.metricsAnswer('small')
  assert.match(await host.relay.metrics(), /bench_relay_ready 1/)
})

test('metrics() rejects once the relay has been shut down', async () => {
  const stopped = await startHost()
  try {
    assert.match(await stopped.relay.metrics(), /bench_relay_ready 1/)
    await stopped.relay.shutdown()
    await assert.rejects(stopped.relay.metrics(), /the relay is stopping or has stopped/)
  } finally {
    await stopped.close()
  }
})
