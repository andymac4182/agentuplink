'use strict'
// Test-only preload (`node -r`) for scripts/napi-loader.test.cjs.
//
// Node loads a `.node` file with dlopen, so a test cannot plant a harmless
// one.  This replaces the `.node` handler of the test's child process: a
// `.node` file is then JSON, its object is the "native module", and every
// file asked for is recorded.  What the loader asks Node to load, and in
// which order, is exactly what the test observes; that a real library loads
// is checked from the packed tarballs (.github/workflows/napi.yml `smoke`).
//
// It also lets a test stand in another platform, architecture or C library,
// which the loaders read from `process` only.  Only this file reads these
// variables; the shipped packages read none.

const fs = require('node:fs')
const Module = require('node:module')

globalThis.__nativeLoads = []
Module._extensions['.node'] = (module, filename) => {
  globalThis.__nativeLoads.push(filename)
  const stub = JSON.parse(fs.readFileSync(filename, 'utf8'))
  if (stub.throwOnLoad) throw new Error(`fake native module refused to load: ${stub.marker}`)
  module.exports = stub
}

const { FAKE_PLATFORM, FAKE_ARCH, FAKE_GLIBC } = process.env
if (FAKE_PLATFORM) Object.defineProperty(process, 'platform', { value: FAKE_PLATFORM })
if (FAKE_ARCH) Object.defineProperty(process, 'arch', { value: FAKE_ARCH })
if (FAKE_GLIBC) {
  // `none` is a C library that is not glibc (musl): the report has no
  // glibc version at all.
  const header = FAKE_GLIBC === 'none' ? {} : { glibcVersionRuntime: FAKE_GLIBC }
  process.report.getReport = () => ({ header })
}
