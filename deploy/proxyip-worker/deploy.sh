#!/usr/bin/env bash
set -euo pipefail
REVISION="${1:-main}"
WORKER_NAME="${2:-cloudflarebestip-proxyip-checker}"
cd "$(dirname "$0")"
curl -fL "https://raw.githubusercontent.com/cmliu/CF-Workers-CheckProxyIP/${REVISION}/_worker.js" -o _worker.upstream.js
if [[ ! -s _worker.upstream.js || $(wc -c < _worker.upstream.js) -lt 10000 ]] \
  || ! grep -q "export default" _worker.upstream.js \
  || ! grep -q "cloudflare:sockets" _worker.upstream.js; then
  echo "Downloaded upstream CMLiu Worker source is missing, incomplete, or no longer a socket-capable Module Worker" >&2
  exit 1
fi
npx wrangler deploy --name "$WORKER_NAME"
echo "API-only Worker deployed. Configure its root URL in CloudflareBestIP (API protocol: auto/CMLiu)."
echo "Optional authentication: npx wrangler secret put API_TOKEN"
