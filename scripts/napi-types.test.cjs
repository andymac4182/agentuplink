'use strict'

// E1-86: the declarations and the CommonJS bridge must describe the same
// package. The fixture deliberately uses the loader-test stand-in rather than
// a built addon, so this remains an executable package-contract check on a
// checkout that has not built Rust yet. A TypeScript binary, when available,
// additionally compiles the strict NodeNext consumers below.

const assert = require('node:assert')
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')

const REPO = path.join(__dirname, '..')
const PRELOAD = path.join(__dirname, 'napi-test-support', 'fake-native.cjs')
const NAMES = ['client-napi', 'relay-napi']
const scratch = []

process.once('exit', () => {
  for (const directory of scratch) fs.rmSync(directory, { recursive: true, force: true })
})

function temporary() {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'napi-types-test-')))
  scratch.push(directory)
  return directory
}

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, text)
}

function packageVersion(name) {
  return JSON.parse(fs.readFileSync(path.join(REPO, 'crates', name, 'package.json'), 'utf8')).version
}

function fakeNative(name) {
  return JSON.stringify({
    ADDON_VERSION: packageVersion(name),
    EVENT_QUEUE_CAPACITY: 128,
  })
}

/** Assemble both published package layouts with harmless stand-in addons. */
function assemble() {
  const root = temporary()
  for (const name of NAMES) {
    const source = path.join(REPO, 'crates', name)
    const directory = path.join(root, 'node_modules', '@agentuplink', name)
    fs.mkdirSync(directory, { recursive: true })
    for (const file of ['index.js', 'index.d.ts', 'package.json']) {
      fs.copyFileSync(path.join(source, file), path.join(directory, file))
    }
    write(path.join(directory, `${name}.node`), fakeNative(name))
  }
  return root
}

function run(root, script, extension = '.cjs') {
  const file = path.join(root, `consumer${extension}`)
  fs.writeFileSync(file, script)
  const child = spawnSync(process.execPath, ['-r', PRELOAD, file], {
    cwd: root,
    env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
    encoding: 'utf8',
    timeout: 30_000,
  })
  assert.strictEqual(child.status, 0, child.stderr || child.stdout)
  return child.stdout.trim()
}

test('packed-loader fixtures preserve the CommonJS export surface', () => {
  const root = assemble()
  const output = run(
    root,
    `const client = require('@agentuplink/client-napi')
const relay = require('@agentuplink/relay-napi')
if (typeof client.startClient !== 'function') throw new Error('missing client factory')
if (typeof relay.EmbeddedRelay !== 'function') throw new Error('missing relay factory')
if (typeof client.version !== 'string' || typeof relay.version !== 'string') throw new Error('missing versions')
process.stdout.write(JSON.stringify({ client: Object.keys(client).sort(), relay: Object.keys(relay).sort() }))
`,
  )
  assert.deepStrictEqual(JSON.parse(output), {
    client: ['EVENT_QUEUE_CAPACITY', 'createDeviceCsr', 'startClient', 'version'],
    relay: ['EmbeddedRelay', 'initLogging', 'version'],
  })
})

test('packed-loader fixtures support native ESM named imports', () => {
  const root = assemble()
  const output = run(
    root,
    `import { EVENT_QUEUE_CAPACITY, createDeviceCsr, startClient, version as clientVersion } from '@agentuplink/client-napi'
import { EmbeddedRelay, initLogging, version as relayVersion } from '@agentuplink/relay-napi'
if (typeof startClient !== 'function') throw new Error('missing client factory')
if (typeof createDeviceCsr !== 'function') throw new Error('missing CSR factory')
if (typeof EmbeddedRelay !== 'function') throw new Error('missing relay factory')
if (typeof EVENT_QUEUE_CAPACITY !== 'number') throw new Error('missing client constant')
if (typeof clientVersion !== 'string' || typeof relayVersion !== 'string') throw new Error('missing versions')
if (initLogging !== undefined && typeof initLogging !== 'function') throw new Error('invalid relay logger')
process.stdout.write('ok')
`,
    '.mjs',
  )
  assert.strictEqual(output, 'ok')
})

test('CSR wrapper refuses malformed IDs without echoing the input', () => {
  const root = assemble()
  const output = run(
    root,
    `const { createDeviceCsr } = require('@agentuplink/client-napi')
const marker = 'not-a-uuid-private-marker'
try {
  createDeviceCsr(marker)
  throw new Error('invalid ID unexpectedly accepted')
} catch (error) {
  if (error.code !== 'INVALID_CONFIG') throw error
  if (error.message !== 'deviceId must be a UUID') throw error
  if (error.message.includes(marker)) throw new Error('input echoed in error')
}
process.stdout.write('ok')
`,
  )
  assert.strictEqual(output, 'ok')
})

function findTsc() {
  const requested = process.env.TSC
  const command = requested || (process.platform === 'win32' ? 'tsc.cmd' : 'tsc')
  const probe = spawnSync(command, ['--version'], { encoding: 'utf8' })
  return probe.status === 0 ? command : undefined
}

function compile(tsc, root, file) {
  const source = path.join(__dirname, 'napi-types-fixtures', file)
  const local = path.join(root, file)
  fs.copyFileSync(source, local)
  const config = path.join(root, `tsconfig-${path.basename(file, path.extname(file))}.json`)
  write(
    config,
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        skipLibCheck: true,
        noEmit: true,
        verbatimModuleSyntax: true,
        types: [],
      },
      files: [path.join(__dirname, 'napi-types-fixtures', 'node-shims.d.ts'), local],
    }),
  )
  return spawnSync(tsc, ['--project', config], { cwd: root, encoding: 'utf8', timeout: 30_000 })
}

test('strict NodeNext positive consumer compiles with type-only Client and factories', { skip: !findTsc() }, () => {
  const tsc = findTsc()
  const root = assemble()
  write(path.join(root, 'package.json'), JSON.stringify({ type: 'module' }))
  const result = compile(tsc, root, 'consumer.mts')
  assert.strictEqual(result.status, 0, result.stdout + result.stderr)
})

for (const file of ['client-constructor.mts', 'client-value-import.mts', 'relay-constructor.mts']) {
  test(`strict NodeNext rejects ${file}`, { skip: !findTsc() }, () => {
    const tsc = findTsc()
    const root = assemble()
    write(path.join(root, 'package.json'), JSON.stringify({ type: 'module' }))
    const result = compile(tsc, root, file)
    assert.notStrictEqual(result.status, 0, `fixture unexpectedly compiled:\n${result.stdout}${result.stderr}`)
  })
}
