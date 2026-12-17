// Dedicated demo status origins only. The operator starts l for a bounded
// laptop test. Systemd starts a and b under the existing status service users.
'use strict';
const {createOrigin} = require('./http-load-origin.cjs');
const label = process.argv[2];
if (process.argv.length !== 3 || !['a', 'b', 'l'].includes(label)) process.exit(2);
const {server} = createOrigin({label, delayMs:0});
server.on('error', () => { console.error('Demo origin unavailable'); process.exit(1); });
server.listen(label === 'b' ? 19486 : 19485, '127.0.0.1', () => console.log('ready'));
