#!/usr/bin/env node
'use strict'

// Install one or both embedding packages from local npm tarballs.
//
// The registry is deliberately not involved here.  The tarballs are copied
// into a stable vendor directory, checked before npm sees them, and recorded
// in the consuming project's package-lock.json.  The package.json dependency
// remains the exact package version (rather than npm's `file:` spelling), so
// the example manifests continue to describe the package they require.  The
// lock file's resolved path and integrity bind the install to the copied
// bytes.  A clean `npm ci --ignore-scripts` is run before this command
// succeeds.
//
//   node scripts/napi-install.cjs --project ./app \
//     --relay-tarball ./agentuplink-relay-napi-0.1.0.tgz \
//     --client-tarball ./agentuplink-client-napi-0.1.0.tgz
//
// The vendor directory and its tarballs are intentional inputs to the lock
// file.  Keep them beside the project (or pass --vendor-dir to a checked-in
// artifact directory) so a later `npm ci` can reproduce the installation.

const { spawnSync } = require('node:child_process')
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const zlib = require('node:zlib')

const { PACKAGES, PACKAGE_FILES, objectTarget, Refusal } = require('./napi-pack.cjs')

const PACKAGE_NAMES = Object.keys(PACKAGES)
const DEFAULT_VENDOR = path.join('vendor', 'agentuplink-napi')

function usage() {
  return [
    'usage: node scripts/napi-install.cjs --project DIR',
    '       [--relay-tarball PATH] [--client-tarball PATH]',
    '       [--checksums SHA256SUMS] [--vendor-dir DIR]',
  ].join(' ')
}

function refusal(message) {
  throw new Refusal(message)
}

function parseArguments(argv) {
  const options = {
    project: undefined,
    relayTarball: undefined,
    clientTarball: undefined,
    checksums: undefined,
    vendorDir: undefined,
  }
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index]
    const value = argv[index + 1]
    if (value === undefined) refusal(`${flag} needs a value\n${usage()}`)
    if (flag === '--project' && options.project === undefined) options.project = value
    else if (flag === '--relay-tarball' && options.relayTarball === undefined) options.relayTarball = value
    else if (flag === '--client-tarball' && options.clientTarball === undefined) options.clientTarball = value
    else if (flag === '--checksums' && options.checksums === undefined) options.checksums = value
    else if (flag === '--vendor-dir' && options.vendorDir === undefined) options.vendorDir = value
    else refusal(`unexpected argument ${JSON.stringify(flag)}\n${usage()}`)
  }
  if (!options.project || (!options.relayTarball && !options.clientTarball)) refusal(usage())
  return options
}

function regularFile(file, label) {
  let stat
  try {
    stat = fs.statSync(file)
  } catch (error) {
    refusal(`${label}: cannot read ${file}: ${error.message}`)
  }
  if (!stat.isFile()) refusal(`${label}: ${file} is not a regular file`)
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

function sha512Integrity(file) {
  return `sha512-${crypto.createHash('sha512').update(fs.readFileSync(file)).digest('base64')}`
}

/**
 * Read the regular files in npm's gzip-compressed ustar archive.  npm pack
 * writes ordinary file and directory records; links and extension records are
 * rejected so an archive cannot hide a file behind a link or a renamed entry.
 */
function tarballEntries(file) {
  let archive
  try {
    archive = zlib.gunzipSync(fs.readFileSync(file))
  } catch (error) {
    refusal(`${file}: cannot read gzip tarball: ${error.message}`)
  }
  const files = new Map()
  const field = (at, length) => {
    const value = archive.subarray(at, at + length)
    const end = value.indexOf(0)
    return value.subarray(0, end === -1 ? length : end).toString('utf8')
  }
  for (let at = 0; at + 512 <= archive.length; ) {
    if (archive.subarray(at, at + 512).every((byte) => byte === 0)) break
    const name = field(at, 100)
    const prefix = field(at + 345, 155)
    const fullName = prefix ? `${prefix}/${name}` : name
    const size = parseInt(field(at + 124, 12).trim(), 8)
    const type = field(at + 156, 1)
    if (!Number.isInteger(size) || size < 0 || at + 512 + size > archive.length) {
      refusal(`${file}: unreadable tar entry ${JSON.stringify(fullName)}`)
    }
    const body = archive.subarray(at + 512, at + 512 + size)
    if (type === '0' || type === '') {
      if (files.has(fullName)) refusal(`${file}: ${fullName} is in the tarball twice`)
      files.set(fullName, Buffer.from(body))
    } else if (type !== '5') {
      refusal(`${file}: unexpected tar entry type ${JSON.stringify(type)} for ${fullName}`)
    }
    at += 512 + Math.ceil(size / 512) * 512
  }
  return files
}

function sorted(values) {
  return [...values].sort()
}

function expectedManifestFiles(name) {
  return ['index.js', 'index.d.ts', 'README.md', 'LICENSE', `prebuilds/*/${name}.node`]
}

function expectedPlatforms(name) {
  return sorted(PACKAGES[name].map((target) => target.split('-')[0]).filter((value, index, all) => all.indexOf(value) === index))
}

function expectedArchitectures(name) {
  return sorted(PACKAGES[name].map((target) => target.split('-')[1]).filter((value, index, all) => all.indexOf(value) === index))
}

function currentTarget(platform = process.platform, architecture = process.arch) {
  return `${platform}-${architecture}`
}

function supportsTarget(name, target) {
  return Object.hasOwn(PACKAGES, name) && PACKAGES[name].includes(target)
}

function sameArray(left, right) {
  return Array.isArray(left) && JSON.stringify(sorted(left)) === JSON.stringify(sorted(right))
}

function packageManifest(files, name, tarball) {
  const bytes = files.get('package/package.json')
  if (!bytes) refusal(`${tarball}: package/package.json is missing`)
  let manifest
  try {
    manifest = JSON.parse(bytes.toString('utf8'))
  } catch (error) {
    refusal(`${tarball}: package/package.json is not JSON: ${error.message}`)
  }
  if (manifest.name !== `@agentuplink/${name}`) {
    refusal(`${tarball}: package name is ${JSON.stringify(manifest.name)}, expected @agentuplink/${name}`)
  }
  if (typeof manifest.version !== 'string' || manifest.version.length === 0) {
    refusal(`${tarball}: package version is missing`)
  }
  if (!sameArray(manifest.os, expectedPlatforms(name)) || !sameArray(manifest.cpu, expectedArchitectures(name))) {
    refusal(`${tarball}: package platform metadata does not match its supported prebuilds`)
  }
  if (JSON.stringify(manifest.files) !== JSON.stringify(expectedManifestFiles(name))) {
    refusal(`${tarball}: package files metadata does not match the published layout`)
  }
  for (const key of ['private', 'scripts', 'dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies', 'bin']) {
    if (manifest[key] !== undefined) refusal(`${tarball}: package.json must not contain ${key}`)
  }
  return manifest
}

/** Verify the exact package layout and return its manifest and prebuild targets. */
function verifyTarball(name, tarball) {
  regularFile(tarball, `${name} tarball`)
  const files = tarballEntries(tarball)
  const manifest = packageManifest(files, name, tarball)
  const library = `${name}.node`
  const targets = []
  const expected = new Set(PACKAGE_FILES.map((file) => `package/${file}`))
  expected.add('package/LICENSE')
  for (const file of files.keys()) {
    const match = new RegExp(`^package/prebuilds/([^/]+)/${name}\\.node$`).exec(file)
    if (!match) continue
    const target = match[1]
    if (!PACKAGES[name].includes(target)) refusal(`${tarball}: unsupported prebuild ${target}`)
    const actual = objectTarget(files.get(file).subarray(0, 4096))
    if (actual !== target) refusal(`${tarball}: ${file} is ${actual ? `a ${actual}` : 'not a recognised'} native library`)
    targets.push(target)
    expected.add(file)
  }
  if (targets.length === 0) refusal(`${tarball}: no prebuilds/${name}.node library is present`)
  const extra = [...files.keys()].filter((file) => !expected.has(file))
  const missing = [...expected].filter((file) => !files.has(file))
  if (extra.length || missing.length) {
    refusal(
      `${tarball} does not hold exactly the package layout` +
        (extra.length ? `; unexpected: ${extra.join(', ')}` : '') +
        (missing.length ? `; missing: ${missing.join(', ')}` : ''),
    )
  }
  const target = currentTarget()
  if (!supportsTarget(name, target)) {
    refusal(`${name} cannot be installed on ${target}; supported: ${PACKAGES[name].join(', ')}`)
  }
  if (!targets.includes(target)) {
    refusal(`${tarball} has no prebuild for ${target}; present: ${targets.sort().join(', ')}`)
  }
  return { manifest, target, targets: sorted(targets), sha256: sha256(tarball), integrity: sha512Integrity(tarball) }
}

function checksumFile(file) {
  if (!file) return new Map()
  regularFile(file, 'checksum file')
  const result = new Map()
  for (const [lineNumber, line] of fs.readFileSync(file, 'utf8').split(/\r?\n/).entries()) {
    if (line.trim() === '') continue
    const match = /^([0-9a-f]{64})  \*?(.+)$/.exec(line)
    if (!match) refusal(`${file}:${lineNumber + 1}: expected '<sha256>  <file>'`)
    const name = path.basename(match[2])
    if (result.has(name)) refusal(`${file}:${lineNumber + 1}: duplicate checksum for ${name}`)
    result.set(name, match[1])
  }
  if (result.size === 0) refusal(`${file}: checksum file is empty`)
  return result
}

function checkChecksum(checksums, tarball, digest) {
  if (checksums.size === 0) return
  const name = path.basename(tarball)
  const expected = checksums.get(name)
  if (!expected) refusal(`checksum file has no entry for ${name}`)
  if (expected !== digest) refusal(`${name}: SHA-256 ${digest} does not match the checksum file (${expected})`)
}

/**
 * Return an npm invocation that does not pass user-controlled paths through a
 * shell.  On Windows `npm.cmd` is a shell script; invoking it with
 * `shell: true` would make a tarball or project path containing `&`, `|`, or
 * another metacharacter executable syntax.  The official Node distribution
 * carries npm's CLI beside node.exe, so run that JavaScript entrypoint with
 * the same node executable instead.  The npm_execpath fallback supports
 * managed Node installations which expose the CLI at a different prefix.
 */
function npmInvocation() {
  if (process.platform !== 'win32') return { command: 'npm', prefix: [] }

  const candidates = []
  const add = (file) => {
    if (!file || candidates.includes(file)) return
    try {
      if (fs.statSync(file).isFile()) candidates.push(file)
    } catch {
      // The next official installation layout may still be present.
    }
  }
  const nodeDirectory = path.dirname(process.execPath)
  for (const entry of ['npm-cli.js', 'npm-cli.mjs']) {
    add(path.join(nodeDirectory, 'node_modules', 'npm', 'bin', entry))
  }
  if (process.env.npm_execpath && path.isAbsolute(process.env.npm_execpath)) add(process.env.npm_execpath)
  for (const directory of (process.env.PATH || '').split(path.delimiter)) {
    if (!directory) continue
    for (const entry of ['npm-cli.js', 'npm-cli.mjs']) {
      add(path.join(directory, 'node_modules', 'npm', 'bin', entry))
    }
  }
  const cli = candidates[0]
  if (!cli) refusal('cannot locate the official npm CLI JavaScript entrypoint on Windows')
  return { command: process.execPath, prefix: [cli] }
}

function runNpm(args, project) {
  const invocation = npmInvocation()
  const child = spawnSync(invocation.command, [...invocation.prefix, ...args], {
    cwd: project,
    encoding: 'utf8',
    stdio: ['ignore', 'inherit', 'inherit'],
  })
  if (child.error) refusal(`npm ${args[0]} did not start: ${child.error.message}`)
  if (child.status !== 0) refusal(`npm ${args[0]} exited ${child.status}`)
}

function readManifest(project) {
  const file = path.join(project, 'package.json')
  regularFile(file, 'project manifest')
  let manifest
  const text = fs.readFileSync(file, 'utf8')
  try {
    manifest = JSON.parse(text)
  } catch (error) {
    refusal(`${file} is not JSON: ${error.message}`)
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) refusal(`${file} must hold a JSON object`)
  return { file, text, manifest }
}

function dependencyLocation(manifest, packageName, version) {
  for (const table of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const value = manifest[table]?.[packageName]
    if (value !== undefined) {
      if (value !== version) {
        refusal(`${packageName} in ${table} is ${JSON.stringify(value)}, expected the exact tarball version ${version}`)
      }
      return table
    }
  }
  return 'dependencies'
}

function setDependency(manifest, name, version, table) {
  if (!manifest[table] || typeof manifest[table] !== 'object' || Array.isArray(manifest[table])) manifest[table] = {}
  manifest[table][name] = version
}

function lockEntry(project, packageName) {
  const lockFile = path.join(project, 'package-lock.json')
  regularFile(lockFile, 'package lock')
  let lock
  try {
    lock = JSON.parse(fs.readFileSync(lockFile, 'utf8'))
  } catch (error) {
    refusal(`${lockFile} is not JSON: ${error.message}`)
  }
  if (!lock || typeof lock !== 'object' || !lock.packages || typeof lock.packages !== 'object') {
    refusal(`${lockFile} is not a lockfileVersion 2 or 3 package lock`)
  }
  const entry = lock.packages[`node_modules/${packageName}`]
  if (!entry || typeof entry !== 'object') refusal(`${lockFile} has no node_modules/${packageName} entry`)
  return { lockFile, lock, entry }
}

function lockResolvedPath(project, resolved) {
  if (typeof resolved !== 'string' || !resolved.startsWith('file:')) return undefined
  const value = resolved.slice('file:'.length)
  return path.resolve(project, value)
}

function verifyLock(project, packageName, details) {
  const { lockFile, lock, entry } = lockEntry(project, packageName)
  if (entry.version !== details.manifest.version) {
    refusal(`${lockFile}: ${packageName} is version ${entry.version}, expected ${details.manifest.version}`)
  }
  if (entry.integrity !== details.integrity) {
    refusal(`${lockFile}: ${packageName} integrity does not match the verified tarball`)
  }
  const resolved = lockResolvedPath(project, entry.resolved)
  if (!resolved || !fs.existsSync(resolved)) refusal(`${lockFile}: ${packageName} does not resolve to a local tarball`)
  if (sha256(resolved) !== details.sha256) refusal(`${lockFile}: ${packageName} resolved tarball bytes changed`)
  return { lockFile, lock }
}

function writeJson(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`)
}

function install(project, packages, vendorDir) {
  const originalManifest = readManifest(project)
  const lockFile = path.join(project, 'package-lock.json')
  const originalLock = fs.existsSync(lockFile) ? fs.readFileSync(lockFile) : undefined
  const locations = new Map()
  let manifestChanged = false
  try {
    for (const [name, details] of packages) {
      const packageName = `@agentuplink/${name}`
      const table = dependencyLocation(originalManifest.manifest, packageName, details.manifest.version)
      locations.set(name, table)
      if (originalManifest.manifest[table]?.[packageName] === undefined) {
        setDependency(originalManifest.manifest, packageName, details.manifest.version, table)
        manifestChanged = true
      }
    }

    fs.mkdirSync(vendorDir, { recursive: true })
    const local = []
    for (const [name, details] of packages) {
      const destination = path.join(vendorDir, `agentuplink-${name}-${details.manifest.version}.tgz`)
      if (fs.existsSync(destination)) {
        const existing = fs.lstatSync(destination)
        if (!existing.isFile() || existing.isSymbolicLink()) refusal(`${destination}: existing vendor entry is not a regular file`)
        if (sha256(destination) !== details.sha256) {
          refusal(`${destination}: a different tarball is already vendored; use a new version or remove it deliberately`)
        }
      } else {
        fs.copyFileSync(details.tarball, destination)
        if (sha256(destination) !== details.sha256) refusal(`${destination}: copied tarball bytes changed`)
      }
      details.destination = destination
      local.push(path.relative(project, destination))
    }

    // npm records a file: dependency when given a tarball.  We repair the
    // lockfile's root spec to the exact version after npm resolves it, while
    // keeping each node_modules entry's local resolved path and integrity.
    runNpm(
      [
        'install',
        '--ignore-scripts',
        '--no-audit',
        '--no-fund',
        '--package-lock-only',
        '--save-exact',
        ...local,
      ],
      project,
    )

    const afterInstall = readManifest(project)
    for (const [name, details] of packages) {
      setDependency(afterInstall.manifest, `@agentuplink/${name}`, details.manifest.version, locations.get(name))
    }
    // If no dependency had to be added, preserve the consumer's original
    // formatting and unrelated fields exactly.  Otherwise retain npm's
    // fields and replace only the addon specs with exact versions.
    if (!manifestChanged) fs.writeFileSync(afterInstall.file, originalManifest.text)
    else writeJson(afterInstall.file, afterInstall.manifest)

    // Keep package.json and package-lock.json semantically aligned.  npm's
    // resolver has already bound the node_modules entries to the local files.
    const firstName = packages.keys().next().value
    const lock = lockEntry(project, `@agentuplink/${firstName}`).lock
    for (const [name, details] of packages) {
      const packageName = `@agentuplink/${name}`
      const root = lock.packages['']
      if (!root || typeof root !== 'object') refusal(`${lockFile}: root package entry is missing`)
      const table = locations.get(name)
      if (!root[table] || typeof root[table] !== 'object') root[table] = {}
      root[table][packageName] = details.manifest.version
    }
    writeJson(lockFile, lock)

    runNpm(['ci', '--ignore-scripts', '--no-audit', '--no-fund'], project)
    for (const [name, details] of packages) {
      verifyLock(project, `@agentuplink/${name}`, details)
      const installed = path.join(project, 'node_modules', '@agentuplink', name)
      let installedManifest
      try {
        installedManifest = JSON.parse(fs.readFileSync(path.join(installed, 'package.json'), 'utf8'))
      } catch (error) {
        refusal(`${installed}: installed package.json cannot be read: ${error.message}`)
      }
      if (installedManifest.name !== `@agentuplink/${name}` || installedManifest.version !== details.manifest.version) {
        refusal(`${installed} is not the verified ${details.manifest.version} package`)
      }
      const native = path.join(installed, 'prebuilds', details.target, `${name}.node`)
      regularFile(native, `${installed}: prebuild for ${details.target}`)
    }
  } catch (error) {
    // Leave the vendor archives for inspection/retry, but do not leave a
    // package.json and lockfile that disagree after a failed install.
    fs.writeFileSync(originalManifest.file, originalManifest.text)
    if (originalLock === undefined) fs.rmSync(lockFile, { force: true })
    else fs.writeFileSync(lockFile, originalLock)
    throw error
  }
}

function main() {
  try {
    if (process.argv.slice(2).some((argument) => argument === '--help' || argument === '-h')) {
      process.stdout.write(`${usage()}\n`)
      return
    }
    const options = parseArguments(process.argv.slice(2))
    const project = path.resolve(options.project)
    let stat
    try {
      stat = fs.statSync(project)
    } catch (error) {
      refusal(`${project}: ${error.message}`)
    }
    if (!stat.isDirectory()) refusal(`${project} is not a project directory`)
    const checksums = checksumFile(options.checksums && path.resolve(options.checksums))
    const packages = new Map()
    for (const [name, input] of [['relay-napi', options.relayTarball], ['client-napi', options.clientTarball]]) {
      if (!input) continue
      const tarball = path.resolve(input)
      const details = verifyTarball(name, tarball)
      checkChecksum(checksums, tarball, details.sha256)
      details.tarball = tarball
      packages.set(name, details)
    }
    const versions = sorted([...packages.values()].map((details) => details.manifest.version))
    if (new Set(versions).size !== 1) refusal(`addon tarballs must have one matched version, got ${versions.join(', ')}`)
    const vendor = path.resolve(project, options.vendorDir || DEFAULT_VENDOR)
    install(project, packages, vendor)
    for (const [name, details] of packages) {
      process.stdout.write(`napi-install: ok @agentuplink/${name} ${details.manifest.version} ${details.target}\n`)
    }
  } catch (error) {
    if (!(error instanceof Refusal)) throw error
    process.stderr.write(`napi-install: ${error.message}\n`)
    process.exitCode = 2
  }
}

if (require.main === module) main()
else {
  module.exports = {
    DEFAULT_VENDOR,
    PACKAGE_NAMES,
    checksumFile,
    currentTarget,
    parseArguments,
    supportsTarget,
    tarballEntries,
    verifyTarball,
    install,
    npmInvocation,
    Refusal,
  }
}
