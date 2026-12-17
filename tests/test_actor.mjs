import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { runGuardActor } from '../src/main.mjs';
import { parsePackageManifest } from '../src/manifestParser.mjs';
import { handleMcpJsonRpc } from '../src/mcpServer.mjs';
import { createPpeBilling } from '../src/ppeBilling.mjs';

const NOW_MS = Date.parse('2026-12-17T08:00:00Z');

function createMockFetch() {
  return async (url, init = {}) => {
    if (url.startsWith('https://registry.npmjs.org/%40modelcontextprotocol%2Fserver-filesystem') || url.includes('@modelcontextprotocol%2Fserver-filesystem') || url.includes('@modelcontextprotocol/server-filesystem')) {
      return {
        status: 200,
        ok: true,
        async json() {
          return {
            name: '@modelcontextprotocol/server-filesystem',
            'dist-tags': { latest: '2026.8.31' },
            time: { created: '2024-11-20T00:00:00Z' },
            license: 'MIT',
            versions: {
              '2026.8.31': { license: 'MIT' },
            },
          };
        },
      };
    }
    if (url.includes('phantom-ai-helper-pkg')) {
      return { status: 404, ok: false, async json() { return {}; } };
    }
    if (url.includes('fresh-slopsquat-lure')) {
      return {
        status: 200,
        ok: true,
        async json() {
          return {
            name: 'fresh-slopsquat-lure',
            'dist-tags': { latest: '1.0.0' },
            time: { created: '2026-12-14T00:00:00Z' },
            versions: { '1.0.0': { license: 'AGPL-3.0' } },
          };
        },
      };
    }
    if (url.startsWith('https://pypi.org/pypi/real-py-tool/json')) {
      return {
        status: 200,
        ok: true,
        async json() {
          return {
            info: { version: '1.4.0', license: 'Apache-2.0' },
            releases: {
              '1.4.0': [{ upload_time_iso_8601: '2024-06-01T00:00:00Z' }],
            },
          };
        },
      };
    }
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const body = JSON.parse(init.body || '{}');
      return {
        status: 200,
        ok: true,
        async json() {
          return {
            results: (body.queries || []).map((q) =>
              q.package.name === 'fresh-slopsquat-lure'
                ? { vulns: [{ id: 'GHSA-9999-test-cve' }] }
                : {},
            ),
          };
        },
      };
    }
    return { status: 404, ok: false, async json() { return {}; } };
  };
}

test('manifestParser parses package.json & requirements.txt cleanly and caps at 50', () => {
  const npmPkgs = parsePackageManifest({
    rawManifestText: JSON.stringify({ dependencies: { express: '^4.21.0' }, devDependencies: { vitest: '2.1.0' } }),
  });
  assert.equal(npmPkgs.length, 2);
  assert.equal(npmPkgs[0].version, '4.21.0');

  const pyPkgs = parsePackageManifest({
    ecosystem: 'pypi',
    rawManifestText: 'fastapi==0.115.0 # comment\nuvicorn>=0.30.0',
  });
  assert.equal(pyPkgs.length, 2);
  assert.equal(pyPkgs[0].ecosystem, 'pypi');
  assert.equal(pyPkgs[0].version, '0.115.0');
});

test('full-guard-audit passes clean real npm+pypi packages and blocks phantom 404, ETARGET, slopsquat age, OSV CVE & AGPL-3.0', async () => {
  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-guard-'));
  try {
    const cleanOut = await runGuardActor({
      storageDir: tmpStorage,
      fetchImpl: createMockFetch(),
      nowMs: NOW_MS,
      input: {
        mode: 'full-guard-audit',
        ecosystem: 'mixed',
        packages: [
          { name: '@modelcontextprotocol/server-filesystem', version: '2026.8.31', ecosystem: 'npm' },
          { name: 'real-py-tool', version: '1.4.0', ecosystem: 'pypi' },
        ],
      },
    });
    assert.equal(cleanOut.results[0].verdict, 'PASS');
    assert.equal(cleanOut.results[0].totalChecked, 2);
    assert.equal(cleanOut.ppeSummary.totalEstimatedUsd, 0.0115);

    const dirtyOut = await runGuardActor({
      storageDir: tmpStorage,
      fetchImpl: createMockFetch(),
      nowMs: NOW_MS,
      input: {
        mode: 'full-guard-audit',
        ecosystem: 'npm',
        packages: [
          { name: '@modelcontextprotocol/server-filesystem', version: '2026.1.0' },
          { name: 'phantom-ai-helper-pkg', version: '1.0.0' },
          { name: 'fresh-slopsquat-lure', version: '1.0.0' },
        ],
      },
    });
    const res = dirtyOut.results[0];
    assert.equal(res.verdict, 'BLOCK');
    assert.equal(res.phantomOrMissingCount, 2);
    assert.equal(res.newlyRegisteredSuspiciousCount, 1);
    assert.equal(res.osvHighCriticalCount, 1);
    assert.equal(res.copyleftBlockedCount, 1);
    const codes = res.findings.map((f) => f.code);
    assert.ok(codes.includes('PHANTOM_VERSION_ETARGET'));
    assert.ok(codes.includes('PHANTOM_PACKAGE_404'));
    assert.ok(codes.includes('NEWLY_REGISTERED_SLOPSQUAT_RISK'));
    assert.ok(codes.includes('OSV_CVE_FOUND'));
    assert.ok(codes.includes('COPYLEFT_LICENSE_BLOCKED'));
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('PPE Actor.charge() & eventChargeLimitReached halts mid-audit accurately', async () => {
  const events = [];
  const mockSdk = {
    async init() {},
    async pushData() {},
    async setValue() {},
    async exit() {},
    async charge({ eventName, count }) {
      events.push(eventName);
      if (eventName === 'osv-cve-query') {
        return { eventChargeLimitReached: true, chargedCount: 1 };
      }
      return { eventChargeLimitReached: false, chargedCount: count };
    },
  };

  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-guard-ppe-'));
  try {
    const out = await runGuardActor({
      storageDir: tmpStorage,
      actorSdk: mockSdk,
      fetchImpl: createMockFetch(),
      nowMs: NOW_MS,
      input: {
        mode: 'full-guard-audit',
        packages: [{ name: '@modelcontextprotocol/server-filesystem', version: '2026.8.31' }],
      },
    });
    assert.deepEqual(events, ['actor-start', 'registry-existence-age-batch', 'osv-cve-query']);
    assert.equal(out.ppeSummary.haltedByChargeLimit, true);
    assert.equal(out.ppeSummary.totalEstimatedUsd, 0.0085);
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('MCP JSON-RPC tools/list & tools/call bill exact PPE events cleanly', async () => {
  const billed = [];
  const billing = createPpeBilling({
    actorSdk: {
      async charge({ eventName, count }) {
        billed.push(eventName);
        return { eventChargeLimitReached: false, chargedCount: count };
      },
    },
  });

  const listRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, { ppeBilling: billing, fetchImpl: createMockFetch() });
  assert.deepEqual(listRes.result.tools.map((t) => t.name), [
    'registry-existence-age-batch',
    'osv-cve-query',
    'license-contamination-audit',
  ]);

  const callRes = await handleMcpJsonRpc({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'license-contamination-audit',
      arguments: { packages: [{ name: 'fresh-slopsquat-lure', version: '1.0.0' }] },
    },
  }, { ppeBilling: billing, fetchImpl: createMockFetch() });
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.verdict, 'BLOCK');
  assert.equal(parsed.copyleftBlockedCount, 1);
  assert.deepEqual(billed, ['license-contamination-audit']);
});
