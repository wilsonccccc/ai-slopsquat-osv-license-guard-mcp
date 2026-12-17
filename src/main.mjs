import fs from 'node:fs';
import path from 'node:path';
import { executeGuardAudit } from './guardOrchestrator.mjs';
import { createMcpHttpServer, startMcpStdioServer } from './mcpServer.mjs';
import { createPpeBilling, resolveApifySdk } from './ppeBilling.mjs';

export async function runGuardActor({ input, storageDir = path.resolve('storage'), fetchImpl = fetch, actorSdk = undefined, nowMs = Date.now() } = {}) {
  const sdk = await resolveApifySdk(actorSdk);
  if (sdk && typeof sdk.init === 'function') {
    await sdk.init();
  }

  const ppe = createPpeBilling({ actorSdk: sdk });
  await ppe.charge('actor-start', 1);

  if (process.argv.includes('--mcp-stdio')) {
    startMcpStdioServer({ ppeBilling: ppe, fetchImpl });
    return { mcpStdioActive: true };
  }

  if (process.env.APIFY_META_ORIGIN === 'STANDBY') {
    const port = Number(process.env.ACTOR_STANDBY_PORT || process.env.APIFY_ACTOR_STANDBY_PORT || 8080);
    const server = createMcpHttpServer({ ppeBilling: ppe, fetchImpl });
    await new Promise((resolve) => server.listen(port, resolve));
    return { mcpStandbyPort: port };
  }

  let payload = input;
  if (!payload && sdk && typeof sdk.getInput === 'function') {
    payload = await sdk.getInput();
  }
  if (!payload) {
    const cliArg = process.argv[2];
    if (cliArg && cliArg.trim().startsWith('{')) {
      payload = JSON.parse(cliArg);
    } else {
      const inputPath = path.join(storageDir, 'key_value_stores', 'default', 'INPUT.json');
      payload = fs.existsSync(inputPath)
        ? JSON.parse(fs.readFileSync(inputPath, 'utf8'))
        : {
            mode: 'full-guard-audit',
            ecosystem: 'npm',
            packages: [{ name: '@modelcontextprotocol/server-filesystem', version: '2026.8.31' }],
          };
    }
  }

  const mode = payload.mode || 'full-guard-audit';
  const results = [];
  if (!ppe.isLimitReached()) {
    results.push(await executeGuardAudit(payload, { mode, ppeBilling: ppe, fetchImpl, nowMs }));
  }

  const ppeSummary = ppe.getSummary();

  if (sdk && typeof sdk.pushData === 'function') {
    if (results.length > 0) await sdk.pushData(results);
    if (typeof sdk.setValue === 'function') await sdk.setValue('PPE_SUMMARY', ppeSummary);
    if (typeof sdk.exit === 'function') await sdk.exit();
  }

  const datasetDir = path.join(storageDir, 'datasets', 'default');
  const kvsDir = path.join(storageDir, 'key_value_stores', 'default');
  fs.mkdirSync(datasetDir, { recursive: true });
  fs.mkdirSync(kvsDir, { recursive: true });
  results.forEach((row, idx) => {
    fs.writeFileSync(path.join(datasetDir, `${String(idx + 1).padStart(9, '0')}.json`), JSON.stringify(row, null, 2), 'utf8');
  });
  fs.writeFileSync(path.join(kvsDir, 'PPE_SUMMARY.json'), JSON.stringify(ppeSummary, null, 2), 'utf8');

  return { results, ppeSummary };
}

const isEntry =
  process.argv[1] &&
  (import.meta.url === `file:///${process.argv[1].replace(/\\/g, '/')}` || process.argv[1].endsWith('main.mjs'));

if (isEntry) {
  const out = await runGuardActor();
  if (out?.results) {
    console.log(JSON.stringify(out, null, 2));
  }
}
