'use strict'
// How `@agentuplink/relay-napi` and `@agentuplink/client-napi` find their
// native library: `node --test scripts/napi-loader.test.cjs`.  Needs no build
// and no npm dependency.
//
// Each case assembles a package in a temporary directory (the crate's own
// `index.js` and `package.json`, and stand-in `.node` files: see
// napi-test-support/fake-native.cjs) and requires it in a child process, so
// the environment and the working directory are the case's own.

const assert = require('node:assert')
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')

const REPO = path.join(__dirname, '..')
const PRELOAD = path.join(__dirname, 'napi-test-support', 'fake-native.cjs')
const HOST = `${process.platform}-${process.arch}`

const PACKAGES = {
  'relay-napi': ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64'],
  'client-napi': ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64'],
}

const scratch = []
process.once('exit', () => {
  for (const directory of scratch) fs.rmSync(directory, { recursive: true, force: true })
})

function temporary() {
  // Resolved: on macOS the temporary directory is behind a symlink, and the
  // paths Node reports are the real ones.
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'napi-loader-test-')))
  scratch.push(directory)
  return directory
}

function packageVersion(name) {
  return JSON.parse(fs.readFileSync(path.join(REPO, 'crates', name, 'package.json'), 'utf8')).version
}

/** A stand-in native module, as the JSON fake-native.cjs loads. */
function stub(name, marker, extra = {}) {
  return JSON.stringify({ marker, ADDON_VERSION: packageVersion(name), EVENT_QUEUE_CAPACITY: 1, ...extra })
}

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, text)
}

/**
 * Assemble `@agentuplink/<name>` under a new root.  `files` maps a path
 * inside the package to a stand-in's text.
 */
function assemble(name, files) {
  const root = temporary()
  const directory = path.join(root, 'node_modules', '@agentuplink', name)
  fs.mkdirSync(directory, { recursive: true })
  for (const file of ['index.js', 'package.json']) {
    fs.copyFileSync(path.join(REPO, 'crates', name, file), path.join(directory, file))
  }
  for (const [file, text] of Object.entries(files)) write(path.join(directory, file), text)
  return { root, directory }
}

/**
 * Require the assembled package by name from a script in `root`, in a child
 * process.  Reports what was loaded, or the error thrown.
 */
function load(name, root, { env = {}, cwd = root } = {}) {
  const script = path.join(root, 'main.cjs')
  fs.writeFileSync(
    script,
    `let outcome
try {
  const loaded = require('@agentuplink/${name}')
  outcome = { exports: Object.keys(loaded).sort(), version: loaded.version }
} catch (error) {
  outcome = { code: error.code, message: error.message }
}
outcome.loads = globalThis.__nativeLoads
process.stdout.write(JSON.stringify(outcome))
`,
  )
  const child = spawnSync(process.execPath, ['-r', PRELOAD, script], {
    cwd,
    // Nothing inherited but what a child needs to start.
    env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
    encoding: 'utf8',
    timeout: 30000,
  })
  assert.strictEqual(child.status, 0, `child failed: ${child.stderr}`)
  return JSON.parse(child.stdout)
}

for (const [name, supported] of Object.entries(PACKAGES)) {
  const library = `${name}.node`
  const prebuild = (target) => path.join('prebuilds', target, library)

  test(`${name}: a library beside index.js is loaded (a local build, the harness layout)`, () => {
    const { root, directory } = assemble(name, { [library]: stub(name, 'beside') })
    const outcome = load(name, root)
    assert.deepStrictEqual(outcome.loads, [path.join(directory, library)])
    assert.strictEqual(outcome.code, undefined, outcome.message)
  })

  test(`${name}: with no library beside index.js the prebuild for this platform is loaded`, () => {
    const { root, directory } = assemble(name, {
      [prebuild('linux-x64')]: stub(name, 'prebuild'),
      [prebuild('darwin-arm64')]: stub(name, 'prebuild'),
    })
    const outcome = load(name, root, { env: { FAKE_PLATFORM: 'darwin', FAKE_ARCH: 'arm64' } })
    assert.strictEqual(outcome.code, undefined, outcome.message)
    assert.deepStrictEqual(outcome.loads, [path.join(directory, prebuild('darwin-arm64'))])
  })

  test(`${name}: the library beside index.js is tried before the prebuild`, () => {
    const { root, directory } = assemble(name, {
      [library]: stub(name, 'beside'),
      [prebuild(HOST)]: stub(name, 'prebuild'),
    })
    assert.deepStrictEqual(load(name, root).loads, [path.join(directory, library)])
  })

  test(`${name}: the package exports its version`, () => {
    const { root } = assemble(name, { [library]: stub(name, 'beside') })
    const outcome = load(name, root)
    assert.strictEqual(outcome.version, packageVersion(name))
    assert.ok(outcome.exports.includes('version'))
  })

  test(`${name}: nothing in the environment or the working directory redirects the load`, () => {
    // A complete planted package, loadable by name through NODE_PATH, and
    // planted libraries wherever a variable or a relative path could name one.
    const planted = temporary()
    const plantedPackage = path.join(planted, 'node_modules', '@agentuplink', name)
    write(path.join(plantedPackage, 'package.json'), JSON.stringify({ name: `@agentuplink/${name}`, main: library }))
    const plantedFiles = [
      path.join(plantedPackage, library),
      path.join(plantedPackage, prebuild('darwin-arm64')),
      path.join(planted, library),
      path.join(planted, prebuild('darwin-arm64')),
      path.join(planted, 'node_modules', library),
    ]
    for (const file of plantedFiles) write(file, stub(name, 'planted'))
    const env = {
      FAKE_PLATFORM: 'darwin',
      FAKE_ARCH: 'arm64',
      NODE_PATH: [path.join(planted, 'node_modules'), planted].join(path.delimiter),
      RELAY_NAPI_BINARY: plantedFiles[2],
      CLIENT_NAPI_BINARY: plantedFiles[2],
      RELAY_NAPI_TEST_BINARY: plantedFiles[2],
      NAPI_RS_NATIVE_LIBRARY_PATH: plantedFiles[2],
      npm_config_prefix: planted,
      HOME: planted,
    }

    // With its own prebuild, the package loads that and only that.
    const whole = assemble(name, { [prebuild('darwin-arm64')]: stub(name, 'prebuild') })
    const loaded = load(name, whole.root, { env, cwd: planted })
    assert.strictEqual(loaded.code, undefined, loaded.message)
    assert.deepStrictEqual(loaded.loads, [path.join(whole.directory, prebuild('darwin-arm64'))])

    // With no library of its own it loads nothing: it fails, coded.
    const empty = assemble(name, {})
    const refused = load(name, empty.root, { env, cwd: planted })
    assert.deepStrictEqual(refused.loads, [])
    assert.strictEqual(refused.code, 'UNSUPPORTED_PLATFORM')
  })

  test(`${name}: a prebuild for another platform is not loaded`, () => {
    const { root } = assemble(name, { [prebuild('darwin-x64')]: stub(name, 'other platform') })
    const outcome = load(name, root, { env: { FAKE_PLATFORM: 'darwin', FAKE_ARCH: 'arm64' } })
    assert.deepStrictEqual(outcome.loads, [])
    assert.strictEqual(outcome.code, 'UNSUPPORTED_PLATFORM')
  })

  test(`${name}: an unsupported platform is refused by name, with the supported list`, () => {
    // Even with a file where its prebuild would be: the list is fixed.
    const { root } = assemble(name, { [prebuild('sunos-mips')]: stub(name, 'unsupported') })
    const outcome = load(name, root, { env: { FAKE_PLATFORM: 'sunos', FAKE_ARCH: 'mips' } })
    assert.deepStrictEqual(outcome.loads, [])
    assert.strictEqual(outcome.code, 'UNSUPPORTED_PLATFORM')
    assert.match(outcome.message, /sunos-mips/)
    for (const target of supported) assert.ok(outcome.message.includes(target), `${target} in: ${outcome.message}`)
  })

  test(`${name}: Windows arm64 is not admitted by the loader`, () => {
    // The client manifest has broad `win32` and `arm64` fields because npm
    // cannot express platform/architecture tuples.  The fixed loader list is
    // authoritative and must still reject the unsupported combination.
    const { root } = assemble(name, { [prebuild('win32-arm64')]: stub(name, 'unsupported') })
    const outcome = load(name, root, { env: { FAKE_PLATFORM: 'win32', FAKE_ARCH: 'arm64' } })
    assert.deepStrictEqual(outcome.loads, [])
    assert.strictEqual(outcome.code, 'UNSUPPORTED_PLATFORM')
    assert.match(outcome.message, /win32-arm64/)
  })

  test(`${name}: Linux without glibc is refused before the prebuild is loaded`, () => {
    const { root } = assemble(name, { [prebuild('linux-x64')]: stub(name, 'prebuild') })
    const outcome = load(name, root, { env: { FAKE_PLATFORM: 'linux', FAKE_ARCH: 'x64', FAKE_GLIBC: 'none' } })
    assert.deepStrictEqual(outcome.loads, [])
    assert.strictEqual(outcome.code, 'UNSUPPORTED_PLATFORM')
    assert.match(outcome.message, /glibc 2\.28 or later is required/)
  })

  test(`${name}: Linux with a glibc older than 2.28 is refused, 2.28 and later are not`, () => {
    const { root, directory } = assemble(name, { [prebuild('linux-arm64')]: stub(name, 'prebuild') })
    const linux = (glibc) => load(name, root, { env: { FAKE_PLATFORM: 'linux', FAKE_ARCH: 'arm64', FAKE_GLIBC: glibc } })
    const old = linux('2.27')
    assert.deepStrictEqual(old.loads, [])
    assert.strictEqual(old.code, 'UNSUPPORTED_PLATFORM')
    assert.match(old.message, /glibc 2\.28 or later is required.*2\.27/)
    for (const glibc of ['2.28', '2.39', '3.0']) {
      const outcome = linux(glibc)
      assert.strictEqual(outcome.code, undefined, outcome.message)
      assert.deepStrictEqual(outcome.loads, [path.join(directory, prebuild('linux-arm64'))])
    }
  })

  test(`${name}: a library of another version is refused`, () => {
    const other = assemble(name, { [library]: stub(name, 'beside', { ADDON_VERSION: '9.9.9' }) })
    const mismatch = load(name, other.root)
    assert.strictEqual(mismatch.code, 'ADDON_VERSION_MISMATCH')
    assert.match(mismatch.message, /9\.9\.9/)
    assert.ok(mismatch.message.includes(packageVersion(name)))

    // A library built before the version was exported says nothing: refused.
    // On a platform both packages support, whatever the host is: the relay
    // has no Windows prebuild, and there this case met UNSUPPORTED_PLATFORM.
    const silent = assemble(name, { [prebuild('darwin-arm64')]: stub(name, 'prebuild', { ADDON_VERSION: undefined }) })
    const faked = { FAKE_PLATFORM: 'darwin', FAKE_ARCH: 'arm64' }
    assert.strictEqual(load(name, silent.root, { env: faked }).code, 'ADDON_VERSION_MISMATCH')
  })

  test(`${name}: a library that fails to load is that failure, not a fallback to the prebuild`, () => {
    const { root, directory } = assemble(name, {
      [library]: stub(name, 'beside', { throwOnLoad: true }),
      [prebuild(HOST)]: stub(name, 'prebuild'),
    })
    const outcome = load(name, root)
    assert.deepStrictEqual(outcome.loads, [path.join(directory, library)])
    assert.match(outcome.message, /fake native module refused to load: beside/)
  })
}
