import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(scriptDir, "../..");
const workerPath = path.join(scriptDir, "worker-api.js");
const tlsPath = path.join(scriptDir, "tls-client.js");
const outputPath = path.join(projectRoot, "cmd/gui/frontend/public/worker-api.js");

function takeLeadingComment(source, fileName) {
  const match = source.match(/^\s*(\/\*[\s\S]*?\*\/\s*)/);
  if (!match) throw new Error(`${fileName} must start with a license/source comment`);
  return [match[1].trim(), source.slice(match[0].length).trimStart()];
}

const [workerRaw, tlsRaw] = await Promise.all([
  readFile(workerPath, "utf8"),
  readFile(tlsPath, "utf8"),
]);
const [workerNotice, workerBodyRaw] = takeLeadingComment(workerRaw, "worker-api.js");
const [tlsNotice, tlsBodyRaw] = takeLeadingComment(tlsRaw, "tls-client.js");

const workerBody = workerBodyRaw
  .replace(/^import\s*\{\s*connect\s*\}\s*from\s*["']cloudflare:sockets["'];\s*/m, "")
  .replace(/^import\s*\{\s*CertificateCheckingTlsClient\s*\}\s*from\s*["']\.\/tls-client\.js["'];\s*/m, "")
  .trim();
const tlsBody = tlsBodyRaw
  .replace(/\nexport\s*\{\s*TlsClient\s*,\s*CertificateCheckingTlsClient\s*\};?\s*$/, "")
  .trim();

if (/^import\s/m.test(workerBody)) {
  throw new Error("worker-api.js has an import that the copy-source bundler does not understand");
}
if (/\bexport\s*\{/.test(tlsBody)) {
  throw new Error("tls-client.js still contains an export after bundling");
}

const output = [
  "/* GENERATED FILE. Do not edit directly; edit deploy/proxyip-worker/worker-api.js and tls-client.js. */",
  workerNotice,
  'import { connect } from "cloudflare:sockets";',
  tlsNotice,
  tlsBody,
  workerBody,
  "",
].join("\n\n");

await writeFile(outputPath, output, "utf8");
console.log(`Generated ${path.relative(projectRoot, outputPath)} from Worker sources.`);
