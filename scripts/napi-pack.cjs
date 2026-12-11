#!/usr/bin/env node
'use strict'
// Pack one of the napi addon packages into the tarball `npm publish` and
// `npm install <tarball>` take (docs/npm-publishing.md).
//
//   node scripts/napi-pack.cjs --package relay-napi|client-napi \
//        --prebuild <platform>-<arch>=<path to built library> [--prebuild ...] \
//        --out <dir>
//
// It never packs from the crate directory in place: that directory holds
// tests, Rust sources and, after a local build, a library beside index.js.
// It stages a new directory holding exactly the published layout,
//
//   index.js  index.d.ts  package.json  README.md  LICENSE
//   prebuilds/<platform>-<arch>/<name>.node
//
// runs `npm pack` there, then reads the tarball back and requires its file
// list to be exactly that set and each library to be the bytes it was given.
// The tarball's absolute path is the last line of stdout; everything else
// goes to stderr.  Node built-ins only.
//
// Refused: a package or a platform that is not in `PACKAGES`, a
// package.json version that is not the Cargo workspace version, a library
// that is missing, empty, or not an object file of the platform it is named
// for (so two build outputs cannot be swapped unnoticed).

const { spawnSync } = require('node:child_process')
const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const zlib = require('node:zlib')

const REPO = path.join(__dirname, '..')

/** The prebuilds each package supports; the same lists as its index.js. */
const PACKAGES = {
  'relay-napi': ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64'],
  'client-napi': ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64'],
}

/** The files of a package other than its libraries. */
const PACKAGE_FILES = ['index.js', 'index.d.ts', 'package.json', 'README.md']

class Refusal extends Error {}

function usage() {
  return (
    'usage: node scripts/napi-pack.cjs --package relay-napi|client-napi ' +
    '--prebuild <platform>-<arch>=<library> [--prebuild ...] --out <dir>'
  )
}

function parseArguments(argv) {
  const options = { package: undefined, out: undefined, prebuilds: [] }
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index]
    const value = argv[index + 1]
    if (value === undefined) throw new Refusal(`${flag} needs a value\n${usage()}`)
    if (flag === '--package' && options.package === undefined) options.package = value
    else if (flag === '--out' && options.out === undefined) options.out = value
    else if (flag === '--prebuild') {
      const equals = value.indexOf('=')
      if (equals <= 0 || equals === value.length - 1) {
        throw new Refusal(`--prebuild takes <platform>-<arch>=<library>, not ${JSON.stringify(value)}`)
      }
      options.prebuilds.push({ target: value.slice(0, equals), source: path.resolve(value.slice(equals + 1)) })
    } else throw new Refusal(`unexpected argument ${JSON.stringify(flag)}\n${usage()}`)
  }
  if (options.package === undefined || options.out === undefined || options.prebuilds.length === 0) {
    throw new Refusal(usage())
  }
  return options
}

/** The `[workspace.package]` version of the repository's Cargo.toml. */
function cargoWorkspaceVersion(repo = REPO) {
  const lines = fs.readFileSync(path.join(repo, 'Cargo.toml'), 'utf8').split(/\r?\n/)
  let inTable = false
  for (const line of lines) {
    const table = /^\s*\[([^\]]+)\]\s*(#.*)?$/.exec(line)
    if (table) {
      inTable = table[1].trim() === 'workspace.package'
      continue
    }
    const version = inTable && /^\s*version\s*=\s*"([^"]+)"\s*(#.*)?$/.exec(line)
    if (version) return version[1]
  }
  throw new Refusal('Cargo.toml has no [workspace.package] version')
}

/**
 * The platform an object file is for, as `<platform>-<arch>`, read from its
 * header; undefined for anything else.
 */
function objectTarget(header) {
  if (header.length < 20) return undefined
  // ELF, 64-bit little-endian: e_machine at 18.
  if (header.readUInt32BE(0) === 0x7f454c46 && header[4] === 2 && header[5] === 1) {
    return { 62: 'linux-x64', 183: 'linux-arm64' }[header.readUInt16LE(18)]
  }
  // Mach-O, 64-bit little-endian: cputype at 4.
  if (header.readUInt32LE(0) === 0xfeedfacf) {
    return { 0x01000007: 'darwin-x64', 0x0100000c: 'darwin-arm64' }[header.readUInt32LE(4)]
  }
  // PE: the COFF machine follows the signature the DOS header points at.
  if (header[0] === 0x4d && header[1] === 0x5a && header.length >= 64) {
    const at = header.readUInt32LE(60)
    if (at + 6 <= header.length && header.readUInt32LE(at) === 0x00004550) {
      return { 0x8664: 'win32-x64', 0xaa64: 'win32-arm64' }[header.readUInt16LE(at + 4)]
    }
  }
  return undefined
}

function checkedPrebuilds(name, prebuilds) {
  const supported = PACKAGES[name]
  const seen = new Set()
  return prebuilds.map(({ target, source }) => {
    if (!supported.includes(target)) {
      throw new Refusal(`${name} has no ${JSON.stringify(target)} prebuild; supported: ${supported.join(', ')}`)
    }
    if (seen.has(target)) throw new Refusal(`--prebuild ${target} given twice`)
    seen.add(target)
    let bytes
    try {
      if (!fs.statSync(source).isFile()) throw new Error('not a regular file')
      bytes = fs.readFileSync(source)
    } catch (error) {
      throw new Refusal(`--prebuild ${target}: cannot read ${source}: ${error.message}`)
    }
    const actual = objectTarget(bytes.subarray(0, 4096))
    if (actual !== target) {
      throw new Refusal(
        `--prebuild ${target}: ${source} is ${actual ? `a ${actual} library` : 'not a native library this tool knows'}`,
      )
    }
    return { target, source, sha256: crypto.createHash('sha256').update(bytes).digest('hex') }
  })
}

/** The regular files of a gzipped tar archive: name to SHA-256. */
function tarballFiles(tarball) {
  const archive = zlib.gunzipSync(fs.readFileSync(tarball))
  const files = new Map()
  const text = (from, length) => {
    const field = archive.subarray(from, from + length)
    const end = field.indexOf(0)
    return field.subarray(0, end === -1 ? length : end).toString('utf8')
  }
  for (let at = 0; at + 512 <= archive.length; ) {
    if (archive.subarray(at, at + 512).every((byte) => byte === 0)) break
    const prefix = text(at + 345, 155)
    const name = prefix ? `${prefix}/${text(at, 100)}` : text(at, 100)
    const size = parseInt(text(at + 124, 12).trim(), 8)
    const type = text(at + 156, 1)
    if (!Number.isInteger(size) || size < 0) throw new Refusal(`${tarball}: unreadable tar entry ${JSON.stringify(name)}`)
    const body = archive.subarray(at + 512, at + 512 + size)
    // Regular files only.  Directories carry nothing; anything else (a
    // link, an extended header renaming an entry) is not what this packs.
    if (type === '0' || type === '') {
      if (files.has(name)) throw new Refusal(`${tarball}: ${name} is in the tarball twice`)
      files.set(name, crypto.createHash('sha256').update(body).digest('hex'))
    } else if (type !== '5') throw new Refusal(`${tarball}: unexpected tar entry type ${JSON.stringify(type)} for ${name}`)
    at += 512 + Math.ceil(size / 512) * 512
  }
  return files
}

function runNpmPack(stage, out) {
  const args = ['pack', '--ignore-scripts', '--pack-destination', out]
  // On Windows npm is a command script, which only a shell can start.
  const child =
    process.platform === 'win32'
      ? spawnSync(`npm ${args.map((arg) => `"${arg}"`).join(' ')}`, { cwd: stage, shell: true, encoding: 'utf8' })
      : spawnSync('npm', args, { cwd: stage, encoding: 'utf8' })
  if (child.error) throw new Refusal(`npm pack did not start: ${child.error.message}`)
  process.stderr.write(child.stderr)
  if (child.status !== 0) throw new Refusal(`npm pack exited ${child.status}`)
}

/**
 * Pack `name` with `prebuilds` (`[{ target, source }]`) into `out`; returns
 * the tarball's absolute path.  `repo` is the checkout packed from.
 */
function pack({ name, prebuilds, out, repo = REPO }) {
  if (!Object.hasOwn(PACKAGES, name)) {
    throw new Refusal(`--package must be one of ${Object.keys(PACKAGES).join(', ')}, not ${JSON.stringify(name)}`)
  }
  const crate = path.join(repo, 'crates', name)
  const manifest = JSON.parse(fs.readFileSync(path.join(crate, 'package.json'), 'utf8'))
  const cargoVersion = cargoWorkspaceVersion(repo)
  if (manifest.version !== cargoVersion) {
    throw new Refusal(
      `crates/${name}/package.json is version ${manifest.version} and the Cargo workspace is ${cargoVersion}; ` +
        'the library reports the Cargo version and the package refuses to load any other',
    )
  }
  if (manifest.name !== `@agentuplink/${name}` || manifest.private) {
    throw new Refusal(`crates/${name}/package.json is not a publishable @agentuplink/${name}`)
  }
  const checked = checkedPrebuilds(name, prebuilds)
  const library = `${name}.node`

  const stage = fs.mkdtempSync(path.join(os.tmpdir(), `napi-pack-${name}-`))
  try {
    for (const file of PACKAGE_FILES) fs.copyFileSync(path.join(crate, file), path.join(stage, file))
    fs.copyFileSync(path.join(repo, 'LICENSE'), path.join(stage, 'LICENSE'))
    for (const { target, source } of checked) {
      const directory = path.join(stage, 'prebuilds', target)
      fs.mkdirSync(directory, { recursive: true })
      fs.copyFileSync(source, path.join(directory, library))
    }
    const destination = path.resolve(out)
    fs.mkdirSync(destination, { recursive: true })
    const tarball = path.join(destination, `agentuplink-${name}-${manifest.version}.tgz`)
    fs.rmSync(tarball, { force: true })
    runNpmPack(stage, destination)
    if (!fs.existsSync(tarball)) throw new Refusal(`npm pack did not write ${tarball}`)

    // What was packed, read back from the tarball itself.
    const packed = tarballFiles(tarball)
    const expected = new Map()
    for (const file of [...PACKAGE_FILES, 'LICENSE']) expected.set(`package/${file}`, null)
    for (const { target, sha256 } of checked) expected.set(`package/prebuilds/${target}/${library}`, sha256)
    const extra = [...packed.keys()].filter((file) => !expected.has(file))
    const missing = [...expected.keys()].filter((file) => !packed.has(file))
    if (extra.length || missing.length) {
      throw new Refusal(
        `${tarball} does not hold exactly the package's files` +
          (extra.length ? `; unexpected: ${extra.join(', ')}` : '') +
          (missing.length ? `; missing: ${missing.join(', ')}` : ''),
      )
    }
    for (const [file, sha256] of expected) {
      if (sha256 !== null && packed.get(file) !== sha256) throw new Refusal(`${tarball}: ${file} is not the library given`)
    }
    for (const file of [...packed.keys()].sort()) process.stderr.write(`packed ${file}\n`)
    return tarball
  } finally {
    fs.rmSync(stage, { recursive: true, force: true })
  }
}

function main() {
  try {
    const options = parseArguments(process.argv.slice(2))
    const tarball = pack({ name: options.package, prebuilds: options.prebuilds, out: options.out })
    process.stdout.write(`${tarball}\n`)
  } catch (error) {
    if (!(error instanceof Refusal)) throw error
    process.stderr.write(`napi-pack: ${error.message}\n`)
    process.exitCode = 2
  }
}

if (require.main === module) main()
else module.exports = { PACKAGES, PACKAGE_FILES, cargoWorkspaceVersion, objectTarget, tarballFiles, pack, Refusal }
