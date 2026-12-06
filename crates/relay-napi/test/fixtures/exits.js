'use strict'
// Child of exit.test.js: a host that stops in order and then has nothing
// left to do.  It must exit by itself; nothing here calls process.exit().
// argv[2]: 'shutdown' (await shutdown(), close the server), 'stopped' (the
// same, having also asked for `relay.stopped`), 'used' (the same, after a
// request and an upgrade were served), 'never' (no shutdown: wait on
// `relay.stopped`, which a running relay never settles).

const http = require('node:http')
const net = require('node:net')
const { addon } = require('../support/host')

const mode = process.argv[2]

async function main() {
  const relay = new addon.EmbeddedRelay(addon.native.startBenchRelay())
  const server = http.createServer((req, res) => relay.handleRequest(req, res))
  server.on('upgrade', (req, socket, head) => relay.handleUpgrade(req, socket, head))
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  let stopped = 'not asked'
  if (mode !== 'shutdown') relay.stopped.then((how) => (stopped = how.reason))
  if (mode === 'used') {
    const port = server.address().port
    await new Promise((resolve, reject) => {
      http.get({ port, host: '127.0.0.1', path: '/small', agent: false }, (res) => res.resume().on('end', resolve)).on('error', reject)
    })
    await new Promise((resolve) => {
      const socket = net.connect({ port, host: '127.0.0.1' })
      socket.write('GET /ws-echo HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n')
      socket.once('data', () => {
        socket.destroy()
        resolve()
      })
    })
  }
  if (mode !== 'never') await relay.shutdown()
  await new Promise((resolve) => server.close(resolve))
  if (mode !== 'shutdown') await relay.stopped
  console.log(JSON.stringify({ event: 'idle', stopped }))
}

main()
