// Build-time examples only. The browser never reads a caller token.
// A complete subshell lets the user paste the command before the prompt.
function callerCurl(...args) {
  return `(
  set +ax
  set -euo pipefail
  unset TOKEN
  read -rs -p 'Short-lived caller token > ' TOKEN
  printf '\\n'
  curl -q --proto '=https' --tlsv1.3 --curves X25519MLKEM768 \\
    --max-time 30 \\
    ${args.join(' \\\n    ')} \\
    --header @- <<HEADERS
Authorization: Bearer $TOKEN
HEADERS
)`;
}

const device = '33333333-3333-4333-8333-333333333333';
const group = '77777777-7777-4777-8777-777777777777';
const service = '88888888-8888-4888-8888-888888888888';
const target = '/status?detail=1';
const status = selector => callerCurl(
  `-H '${selector}'`,
  `-H 'X-Service-ID: ${service}'`,
  `'https://relay.example.test:8443${target}'`,
);
const statusCall = status(`X-Exit-Node-ID: ${device}`);
const groupCall = status(`X-Exit-Node-Group-ID: ${group}`);

const echoCall = (ca, host) => callerCurl(
  `--cacert ${ca} --data-binary hello`,
  `'https://${host}/v1/devices/DEVICE_UUID/services/SERVICE_UUID/echo'`,
);

module.exports = { device, group, service, target, statusCall, groupCall, echoCall };
