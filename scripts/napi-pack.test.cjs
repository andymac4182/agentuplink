'use strict'
// scripts/napi-pack.cjs: `node --test scripts/napi-pack.test.cjs`.  Needs
// npm on PATH and no build: the libraries are stand-ins that carry only the
// object-file header the tool reads.

const assert = require('node:assert')
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')

const REPO = path.join(__dirname, '..')
const TOOL = path.join(__dirname, 'napi-pack.cjs')
const tool = require(TOOL)

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'napi-pack-test-'))
process.once('exit', () => fs.rmSync(scratch, { recursive: true, force: true }))
let serial = 0
const fresh = (label) => {
  const directory = path.join(scratch, `${(serial += 1)}-${label}`)
  fs.mkdirSync(directory, { recursive: true })
  return directory
}

/** A stand-in library: the header of an object file for `target`, then filler. */
function standIn(target) {
  const bytes = Buffer.alloc(256, 0x90)
  bytes.fill(0, 0, 128)
  const [platform, arch] = target.split('-')
  if (platform === 'linux') {
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(bytes)
    bytes.writeUInt16LE({ x64: 62, arm64: 183, riscv64: 243 }[arch], 18)
  } else if (platform === 'darwin') {
    bytes.writeUInt32LE(0xfeedfacf, 0)
    bytes.writeUInt32LE({ x64: 0x01000007, arm64: 0x0100000c }[arch], 4)
  } else if (platform === 'win32') {
    bytes.write('MZ', 0, 'latin1')
    bytes.writeUInt32LE(64, 60)
    bytes.writeUInt32LE(0x00004550, 64)
    bytes.writeUInt16LE({ x64: 0x8664, arm64: 0xaa64 }[arch], 68)
  }
  // Distinct per target, so a library packed under the wrong name is seen.
  bytes.write(target, 200, 'latin1')
  return bytes
}

function library(directory, target, as = target) {
  const file = path.join(directory, `${as}.bin`)
  fs.writeFileSync(file, standIn(target))
  return file
}

function run(args, options = {}) {
  return spawnSync(process.execPath, [TOOL, ...args], { encoding: 'utf8', timeout: 120000, ...options })
}

/** The tarball's entries as `tar` lists them: not the tool's own reader. */
function listed(tarball) {
  const child = spawnSync('tar', ['-tzf', tarball], { encoding: 'utf8' })
  assert.strictEqual(child.status, 0, child.stderr)
  return child.stdout.split(/\r?\n/).filter((line) => line && !line.endsWith('/')).sort()
}

function extracted(tarball, entry) {
  const into = fresh('extract')
  const child = spawnSync('tar', ['-xzf', tarball, '-C', into, entry], { encoding: 'utf8' })
  assert.strictEqual(child.status, 0, child.stderr)
  return fs.readFileSync(path.join(into, entry))
}

for (const [name, supported] of Object.entries(tool.PACKAGES)) {
  test(`${name}: packs exactly the published layout with every supported prebuild`, () => {
    const libraries = fresh('libraries')
    const out = fresh('out')
    const args = ['--package', name, '--out', out]
    for (const target of supported) args.push('--prebuild', `${target}=${library(libraries, target)}`)
    // From another directory: nothing depends on where it is run.
    const child = run(args, { cwd: libraries })
    assert.strictEqual(child.status, 0, child.stderr)

    const lines = child.stdout.trimEnd().split(/\r?\n/)
    const tarball = lines[lines.length - 1]
    const version = JSON.parse(fs.readFileSync(path.join(REPO, 'crates', name, 'package.json'), 'utf8')).version
    assert.strictEqual(tarball, path.join(out, `agentuplink-${name}-${version}.tgz`))
    assert.ok(path.isAbsolute(tarball) && fs.statSync(tarball).isFile())

    const expected = ['LICENSE', 'README.md', 'index.d.ts', 'index.js', 'package.json']
    for (const target of supported) expected.push(`prebuilds/${target}/${name}.node`)
    assert.deepStrictEqual(listed(tarball), expected.map((file) => `package/${file}`).sort())
    for (const target of supported) {
      assert.deepStrictEqual(extracted(tarball, `package/prebuilds/${target}/${name}.node`), standIn(target))
    }
    assert.deepStrictEqual(extracted(tarball, 'package/LICENSE'), fs.readFileSync(path.join(REPO, 'LICENSE')))
    assert.deepStrictEqual(extracted(tarball, 'package/index.js'), fs.readFileSync(path.join(REPO, 'crates', name, 'index.js')))
  })

  test(`${name}: the tool, index.js and package.json name the same platforms`, () => {
    const crate = path.join(REPO, 'crates', name)
    const source = fs.readFileSync(path.join(crate, 'index.js'), 'utf8')
    const list = /^const SUPPORTED = (\[[^\]]*\])$/m.exec(source)
    assert.ok(list, 'index.js declares SUPPORTED')
    assert.deepStrictEqual(JSON.parse(list[1].replaceAll("'", '"')), supported)

    const manifest = JSON.parse(fs.readFileSync(path.join(crate, 'package.json'), 'utf8'))
    assert.deepStrictEqual(manifest.os, [...new Set(supported.map((target) => target.split('-')[0]))].sort())
    assert.deepStrictEqual(manifest.cpu, [...new Set(supported.map((target) => target.split('-')[1]))].sort())
    assert.strictEqual(manifest.name, `@agentuplink/${name}`)
    assert.strictEqual(manifest.version, tool.cargoWorkspaceVersion())
    assert.deepStrictEqual(manifest.files, ['index.js', 'index.d.ts', 'README.md', 'LICENSE', `prebuilds/*/${name}.node`])
    assert.deepStrictEqual(manifest.publishConfig, { access: 'public', provenance: true })
    assert.strictEqual(manifest.repository.url, 'git+https://github.com/andymac4182/agentuplink.git')
    assert.strictEqual(manifest.repository.directory, `crates/${name}`)
    // Nothing runs at install, nothing else is installed, and it can be published.
    for (const key of ['private', 'scripts', 'dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies', 'bin']) {
      assert.strictEqual(manifest[key], undefined, key)
    }
  })
}

test('a prebuild the package does not support is refused', () => {
  const libraries = fresh('libraries')
  const out = fresh('out')
  // The relay does not run on Windows; the client does.
  const windows = `win32-x64=${library(libraries, 'win32-x64')}`
  const refused = run(['--package', 'relay-napi', '--prebuild', windows, '--out', out])
  assert.strictEqual(refused.status, 2)
  assert.match(refused.stderr, /relay-napi has no "win32-x64" prebuild; supported: darwin-arm64, darwin-x64, linux-arm64, linux-x64/)
  assert.strictEqual(refused.stdout, '')
  assert.deepStrictEqual(fs.readdirSync(out), [])

  for (const target of ['linux-riscv64', 'win32-arm64', '../../outside', 'linux-x64/..']) {
    const child = run(['--package', 'client-napi', '--prebuild', `${target}=${library(libraries, 'linux-x64', 'any')}`, '--out', out])
    assert.strictEqual(child.status, 2, target)
    assert.match(child.stderr, /client-napi has no .* prebuild/)
  }
  assert.deepStrictEqual(fs.readdirSync(out), [])
})

test('a library that is not an object file of the platform it is named for is refused', () => {
  const libraries = fresh('libraries')
  const out = fresh('out')
  const swapped = run(['--package', 'client-napi', '--prebuild', `darwin-arm64=${library(libraries, 'darwin-x64')}`, '--out', out])
  assert.strictEqual(swapped.status, 2)
  assert.match(swapped.stderr, /--prebuild darwin-arm64: .* is a darwin-x64 library/)

  const text = path.join(libraries, 'text.bin')
  fs.writeFileSync(text, 'not a library\n')
  const empty = path.join(libraries, 'empty.bin')
  fs.writeFileSync(empty, '')
  for (const file of [text, empty, path.join(libraries, 'absent.bin'), libraries]) {
    const child = run(['--package', 'client-napi', '--prebuild', `linux-x64=${file}`, '--out', out])
    assert.strictEqual(child.status, 2, file)
    assert.match(child.stderr, /--prebuild linux-x64: /)
  }
  assert.deepStrictEqual(fs.readdirSync(out), [])
})

test('arguments that do not name one package, an output directory and distinct prebuilds are refused', () => {
  const libraries = fresh('libraries')
  const out = fresh('out')
  const linux = `linux-x64=${library(libraries, 'linux-x64')}`
  for (const args of [
    [],
    ['--package', 'relay-napi', '--out', out],
    ['--package', 'relay-napi', '--prebuild', linux],
    ['--prebuild', linux, '--out', out],
    ['--package', 'tunnel-relay', '--prebuild', linux, '--out', out],
    ['--package', 'relay-napi', '--prebuild', linux, '--prebuild', linux, '--out', out],
    ['--package', 'relay-napi', '--prebuild', 'linux-x64', '--out', out],
    ['--package', 'relay-napi', '--prebuild', linux, '--out', out, '--registry', 'https://registry.invalid/'],
    ['--package', 'relay-napi', '--package', 'client-napi', '--prebuild', linux, '--out', out],
  ]) {
    const child = run(args)
    assert.strictEqual(child.status, 2, args.join(' '))
    assert.match(child.stderr, /^napi-pack: /)
  }
  assert.deepStrictEqual(fs.readdirSync(out), [])
})

/** A checkout holding what the tool reads, with `edit` applied. */
function checkout(edit) {
  const repo = fresh('repo')
  fs.copyFileSync(path.join(REPO, 'LICENSE'), path.join(repo, 'LICENSE'))
  fs.writeFileSync(path.join(repo, 'Cargo.toml'), '[workspace]\n\n[workspace.package]\nversion = "0.1.0"\n\n[workspace.dependencies]\nversion = "9.9.9"\n')
  for (const name of Object.keys(tool.PACKAGES)) {
    const crate = path.join(repo, 'crates', name)
    fs.mkdirSync(crate, { recursive: true })
    for (const file of tool.PACKAGE_FILES) fs.copyFileSync(path.join(REPO, 'crates', name, file), path.join(crate, file))
  }
  edit(repo)
  return repo
}

function setVersion(repo, name, version) {
  const file = path.join(repo, 'crates', name, 'package.json')
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), version }))
}

test('a package.json version that is not the Cargo workspace version is refused', () => {
  const libraries = fresh('libraries')
  const out = fresh('out')
  const prebuilds = [{ target: 'linux-x64', source: library(libraries, 'linux-x64') }]

  const ahead = checkout((repo) => setVersion(repo, 'relay-napi', '0.2.0'))
  assert.throws(
    () => tool.pack({ name: 'relay-napi', prebuilds, out, repo: ahead }),
    (error) => error instanceof tool.Refusal && /package\.json is version 0\.2\.0 and the Cargo workspace is 0\.1\.0/.test(error.message),
  )
  // The other package of the same checkout still agrees, and packs.
  assert.ok(fs.statSync(tool.pack({ name: 'client-napi', prebuilds, out: fresh('out'), repo: ahead })).isFile())

  const behind = checkout((repo) => {
    const cargo = path.join(repo, 'Cargo.toml')
    fs.writeFileSync(cargo, fs.readFileSync(cargo, 'utf8').replace('version = "0.1.0"', 'version = "0.1.1"'))
  })
  assert.throws(
    () => tool.pack({ name: 'client-napi', prebuilds, out, repo: behind }),
    (error) => error instanceof tool.Refusal && /is version 0\.1\.0 and the Cargo workspace is 0\.1\.1/.test(error.message),
  )
  assert.deepStrictEqual(fs.readdirSync(out), [])
})

test('what else lies in the crate directory is not packed', () => {
  const libraries = fresh('libraries')
  // A local build beside index.js, a test directory and a stray prebuild:
  // each matches package.json `files` or npm's defaults and would be packed
  // from the crate directory in place.
  const repo = checkout((root) => {
    const crate = path.join(root, 'crates', 'client-napi')
    fs.writeFileSync(path.join(crate, 'client-napi.node'), standIn('darwin-arm64'))
    fs.mkdirSync(path.join(crate, 'prebuilds', 'darwin-x64'), { recursive: true })
    fs.writeFileSync(path.join(crate, 'prebuilds', 'darwin-x64', 'client-napi.node'), standIn('darwin-x64'))
    fs.mkdirSync(path.join(crate, 'test'))
    fs.writeFileSync(path.join(crate, 'test', 'loader.test.js'), '')
    fs.writeFileSync(path.join(crate, 'LICENSE'), 'not the repository licence\n')
  })
  const prebuilds = [{ target: 'linux-arm64', source: library(libraries, 'linux-arm64') }]
  const tarball = tool.pack({ name: 'client-napi', prebuilds, out: fresh('out'), repo })
  assert.deepStrictEqual(
    listed(tarball),
    ['LICENSE', 'README.md', 'index.d.ts', 'index.js', 'package.json', 'prebuilds/linux-arm64/client-napi.node'].map((file) => `package/${file}`),
  )
  assert.deepStrictEqual(extracted(tarball, 'package/LICENSE'), fs.readFileSync(path.join(REPO, 'LICENSE')))
})

test('a tarball that is not exactly the layout is refused', () => {
  const libraries = fresh('libraries')
  const out = fresh('out')
  const repo = checkout((root) => {
    const file = path.join(root, 'crates', 'relay-napi', 'package.json')
    const manifest = JSON.parse(fs.readFileSync(file, 'utf8'))
    // index.d.ts dropped from `files`: the tarball is then short of it.
    manifest.files = manifest.files.filter((entry) => entry !== 'index.d.ts')
    fs.writeFileSync(file, JSON.stringify(manifest))
  })
  const prebuilds = [{ target: 'linux-x64', source: library(libraries, 'linux-x64') }]
  assert.throws(
    () => tool.pack({ name: 'relay-napi', prebuilds, out, repo }),
    (error) => error instanceof tool.Refusal && /does not hold exactly the package's files; missing: package\/index\.d\.ts/.test(error.message),
  )
})

test('object files are recognised by their header', () => {
  for (const target of ['linux-x64', 'linux-arm64', 'darwin-x64', 'darwin-arm64', 'win32-x64', 'win32-arm64']) {
    assert.strictEqual(tool.objectTarget(standIn(target)), target)
  }
  assert.strictEqual(tool.objectTarget(standIn('linux-riscv64')), undefined)
  assert.strictEqual(tool.objectTarget(Buffer.from('#!/bin/sh\n')), undefined)
  assert.strictEqual(tool.objectTarget(Buffer.alloc(0)), undefined)
})
