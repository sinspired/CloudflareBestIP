#!/usr/bin/env bash
set -euo pipefail

WORKER_NAME="${1:-cloudflarebestip-proxyip-checker}"
cd "$(dirname "$0")"

if ! command -v npx >/dev/null 2>&1; then
  echo "npx not found. Install Node.js 20 or later first." >&2
  exit 1
fi
if [[ ! -s worker-api.js || ! -s tls-client.js || ! -s wrangler.toml ]]; then
  echo "worker-api.js, tls-client.js or wrangler.toml is missing." >&2
  exit 1
fi
if ! command -v node >/dev/null 2>&1; then
  echo "node not found. Install Node.js 20 or later first." >&2
  exit 1
fi
node --check tls-client.js
node --check worker-api.js

# Validate the bundle and configuration before uploading a new version.
npx --yes wrangler@4 deploy --dry-run --config wrangler.toml --name "$WORKER_NAME"
npx --yes wrangler@4 deploy --config wrangler.toml --name "$WORKER_NAME"
echo "Deployment complete. Enter the Worker root URL in CloudflareBestIP's ProxyIP settings."
echo "Optional authentication: npx --yes wrangler@4 secret put API_TOKEN --config wrangler.toml"
