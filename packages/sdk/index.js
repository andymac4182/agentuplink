'use strict'

// The root entry point is deliberately the HTTP consumer client only. It does
// not load either optional native addon; use ./exit-node or ./relay for those.
module.exports = require('./client')
