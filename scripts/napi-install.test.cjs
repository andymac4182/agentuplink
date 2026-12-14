'use strict'

// `node --test scripts/napi-install.test.cjs` exercises the external
// installation path without compiling Rust.  The native files are synthetic
// object headers; the test is about the tarball, lockfile and platform gates,
// while the real addon load is covered by napi-smoke and the sample gate.

const assert = require('node:assert')
const { spawnSync } = require('node:child_process')
const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')

const REPO = path.join(__dirname, '..')
const PACK = path.join(__dirname, 'napi-pack.cjs')
const INSTALL = path.join(__dirname, 'napi-install.cjs')
const packTool = require(PACK)
const installTool = require(INSTALL)
const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'napi-install-test-')))
const npmCache = path.join(scratch, 'npm-cache')
const target = `${process.platform}-${process.arch}`
const version = JSON.parse(fs.readFileSync(path.join(REPO, 'crates/client-napi/package.json'), 'utf8')).version

process.once('exit', () => fs.rmSync(scratch, { recursive: true, force: true }))

function fresh(label) {
  const directory = path.join(scratch, `${label}-${crypto.randomBytes(4).toString('hex')}`)
  fs.mkdirSync(directory, { recursive: true })
  return directory
}

function standIn(forTarget) {
  const bytes = Buffer.alloc(256, 0x90)
  const [platform, architecture] = forTarget.split('-')
  if (platform === 'linux') {
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(bytes)
    bytes.writeUInt16LE({ x64: 62, arm64: 183 }[architecture], 18)
  } else if (platform === 'darwin') {
    bytes.writeUInt32LE(0xfeedfacf, 0)
    bytes.writeUInt32LE({ x64: 0x01000007, arm64: 0x0100000c }[architecture], 4)
  } else if (platform === 'win32') {
    bytes.write('MZ', 0, 'latin1')
    bytes.writeUInt32LE(64, 60)
    bytes.writeUInt32LE(0x00004550, 64)
    bytes.writeUInt16LE({ x64: 0x8664, arm64: 0xaa64 }[architecture], 68)
  } else {
    throw new Error(`unsupported synthetic target ${forTarget}`)
  }
  bytes.write(forTarget, 200, 'latin1')
  return bytes
}

function makeTarball(name = 'client-napi', forTarget = target) {
  assert.ok(packTool.PACKAGES[name].includes(forTarget), `${name} supports ${forTarget}`)
  const source = path.join(fresh('library'), `${name}.native`)
  fs.writeFileSync(source, standIn(forTarget))
  const out = fresh('dist')
  const child = spawnSync(
    process.execPath,
    [PACK, '--package', name, '--prebuild', `${forTarget}=${source}`, '--out', out],
    {
      encoding: 'utf8',
      env: { ...process.env, NPM_CONFIG_CACHE: npmCache, npm_config_cache: npmCache },
    },
  )
  assert.strictEqual(child.status, 0, child.stderr)
  return path.join(out, `agentuplink-${name}-${version}.tgz`)
}

function makeProject() {
  const project = fresh('project')
  fs.writeFileSync(
    path.join(project, 'package.json'),
    `${JSON.stringify(
      {
        name: 'napi-install-fixture',
        version: '1.0.0',
        private: true,
        dependencies: { '@agentuplink/client-napi': version },
      },
      null,
      2,
    )}\n`,
  )
  return project
}

function runInstall(project, tarball, extra = [], env = {}) {
  return spawnSync(
    process.execPath,
    [INSTALL, '--project', project, '--client-tarball', tarball, ...extra],
    {
      encoding: 'utf8',
      env: { ...process.env, NPM_CONFIG_CACHE: npmCache, npm_config_cache: npmCache, ...env },
    },
  )
}

function spawnNpm(args, options) {
  const invocation = installTool.npmInvocation()
  return spawnSync(invocation.command, [...invocation.prefix, ...args], options)
}

test('installs a matched local tarball, preserves the manifest, and proves a clean npm ci', () => {
  if (!packTool.PACKAGES['client-napi'].includes(target)) return
  const tarball = makeTarball()
  const project = makeProject()
  const originalManifest = fs.readFileSync(path.join(project, 'package.json'))
  const child = runInstall(project, tarball)
  assert.strictEqual(child.status, 0, child.stderr)
  assert.match(child.stdout, new RegExp(`napi-install: ok @agentuplink/client-napi ${version.replaceAll('.', '\\.')} ${target}`))
  assert.deepStrictEqual(fs.readFileSync(path.join(project, 'package.json')), originalManifest)

  const lock = JSON.parse(fs.readFileSync(path.join(project, 'package-lock.json'), 'utf8'))
  assert.strictEqual(lock.packages[''].dependencies['@agentuplink/client-napi'], version)
  const entry = lock.packages['node_modules/@agentuplink/client-napi']
  assert.strictEqual(entry.version, version)
  assert.strictEqual(
    entry.integrity,
    `sha512-${crypto.createHash('sha512').update(fs.readFileSync(tarball)).digest('base64')}`,
  )
  assert.match(entry.resolved, /^file:vendor[\\/]agentuplink-napi[\\/]/)
  assert.strictEqual(fs.existsSync(path.join(project, entry.resolved.slice('file:'.length))), true)

  fs.rmSync(path.join(project, 'node_modules'), { recursive: true, force: true })
  const clean = spawnNpm(['ci', '--ignore-scripts', '--no-audit', '--no-fund'], {
    cwd: project,
    encoding: 'utf8',
    env: { ...process.env, NPM_CONFIG_CACHE: npmCache, npm_config_cache: npmCache },
  })
  assert.strictEqual(clean.status, 0, clean.stderr)
  assert.strictEqual(
    fs.readFileSync(path.join(project, 'node_modules/@agentuplink/client-napi/package.json'), 'utf8').includes(`"version": "${version}"`),
    true,
  )
})

test('refuses a dependency version that does not match the tarball', () => {
  if (!packTool.PACKAGES['client-napi'].includes(target)) return
  const tarball = makeTarball()
  const project = makeProject()
  const manifestFile = path.join(project, 'package.json')
  fs.writeFileSync(manifestFile, fs.readFileSync(manifestFile, 'utf8').replace(`"${version}"`, '"9.9.9"'))
  const child = runInstall(project, tarball)
  assert.strictEqual(child.status, 2)
  assert.match(child.stderr, new RegExp(`expected the exact tarball version ${version.replaceAll('.', '\\.')}`))
  assert.strictEqual(fs.existsSync(path.join(project, 'package-lock.json')), false)
})

test('adds a missing runtime dependency at the exact tarball version', () => {
  if (!packTool.PACKAGES['client-napi'].includes(target)) return
  const tarball = makeTarball()
  const project = fresh('missing-dependency')
  fs.writeFileSync(path.join(project, 'package.json'), `${JSON.stringify({ name: 'missing-dependency', version: '1.0.0' }, null, 2)}\n`)
  const child = runInstall(project, tarball)
  assert.strictEqual(child.status, 0, child.stderr)
  const manifest = JSON.parse(fs.readFileSync(path.join(project, 'package.json'), 'utf8'))
  assert.strictEqual(manifest.dependencies['@agentuplink/client-napi'], version)
  const lock = JSON.parse(fs.readFileSync(path.join(project, 'package-lock.json'), 'utf8'))
  assert.strictEqual(lock.packages[''].dependencies['@agentuplink/client-napi'], version)
})

test('checks the workflow checksum sidecar when one is supplied', () => {
  if (!packTool.PACKAGES['client-napi'].includes(target)) return
  const tarball = makeTarball()
  const project = makeProject()
  const digest = crypto.createHash('sha256').update(fs.readFileSync(tarball)).digest('hex')
  const checksums = path.join(fresh('checksums'), 'SHA256SUMS')
  fs.writeFileSync(checksums, `${digest}  ${path.basename(tarball)}\n`)
  assert.strictEqual(runInstall(project, tarball, ['--checksums', checksums]).status, 0)

  const wrong = path.join(fresh('checksums'), 'SHA256SUMS')
  fs.writeFileSync(wrong, `${'0'.repeat(64)}  ${path.basename(tarball)}\n`)
  const refused = runInstall(makeProject(), tarball, ['--checksums', wrong])
  assert.strictEqual(refused.status, 2)
  assert.match(refused.stderr, /does not match the checksum file/)
})

test('rejects an empty checksum sidecar before changing the project', () => {
  if (!packTool.PACKAGES['client-napi'].includes(target)) return
  const tarball = makeTarball()
  const project = makeProject()
  const manifestFile = path.join(project, 'package.json')
  const originalManifest = fs.readFileSync(manifestFile)
  const checksums = path.join(fresh('checksums'), 'EMPTY-SHA256SUMS')
  fs.writeFileSync(checksums, '\n\n')

  const child = runInstall(project, tarball, ['--checksums', checksums])
  assert.strictEqual(child.status, 2)
  assert.match(child.stderr, /checksum file is empty/)
  assert.deepStrictEqual(fs.readFileSync(manifestFile), originalManifest)
  assert.strictEqual(fs.existsSync(path.join(project, 'package-lock.json')), false)
  assert.strictEqual(fs.existsSync(path.join(project, 'vendor')), false)
})

test('restores the project when npm rejects after the tarball was vendored', () => {
  if (!packTool.PACKAGES['client-napi'].includes(target)) return
  const tarball = makeTarball()
  const project = fresh('npm-failure')
  const manifestFile = path.join(project, 'package.json')
  fs.writeFileSync(
    manifestFile,
    `${JSON.stringify(
      {
        name: 'napi-install-failure-fixture',
        version: '1.0.0',
        private: true,
        dependencies: {
          '@agentuplink/client-napi': version,
          'missing-registry-dependency': '99.99.99',
        },
      },
      null,
      2,
    )}\n`,
  )
  const originalManifest = fs.readFileSync(manifestFile)
  const child = runInstall(
    project,
    tarball,
    [],
    { NPM_CONFIG_OFFLINE: 'true', npm_config_offline: 'true', NPM_CONFIG_REGISTRY: 'https://registry.invalid/' },
  )
  assert.strictEqual(child.status, 2)
  assert.deepStrictEqual(fs.readFileSync(manifestFile), originalManifest)
  assert.strictEqual(fs.existsSync(path.join(project, 'package-lock.json')), false)
  // The archive is retained deliberately so a failed install can be inspected
  // and retried; only the consumer's manifest and lockfile are transactional.
  assert.strictEqual(fs.existsSync(path.join(project, 'vendor', 'agentuplink-napi', `agentuplink-client-napi-${version}.tgz`)), true)
})

test('uses a shell-free npm invocation on every platform', () => {
  const invocation = installTool.npmInvocation()
  assert.ok(typeof invocation.command === 'string' && invocation.command.length > 0)
  assert.ok(Array.isArray(invocation.prefix))
  if (process.platform === 'win32') {
    assert.strictEqual(invocation.command, process.execPath)
    assert.strictEqual(invocation.prefix.length, 1)
    assert.match(invocation.prefix[0], /npm-cli\.(?:js|mjs)$/)
  } else {
    assert.strictEqual(invocation.command, 'npm')
    assert.deepStrictEqual(invocation.prefix, [])
  }
})

test('does not advertise the unsupported Windows arm64 client tuple', () => {
  assert.strictEqual(installTool.supportsTarget('client-napi', 'win32-x64'), true)
  assert.strictEqual(installTool.supportsTarget('client-napi', 'win32-arm64'), false)
  assert.strictEqual(installTool.supportsTarget('relay-napi', 'win32-x64'), false)
})
