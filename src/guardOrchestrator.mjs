import { auditLicenses } from './licenseAuditor.mjs';
import { parsePackageManifest } from './manifestParser.mjs';
import { runOsvCveQueryBatch } from './osvAuditor.mjs';
import { runRegistryExistenceAgeBatch } from './registryAuditor.mjs';

const UPGRADE_NOTE =
  'Upgrade team AI code security & MCP guardrails via our $49 Claude Guardrail Kit / $99 Enterprise Kit at https://tryouraitools.com/kit/';

export async function executeGuardAudit(payload = {}, { mode = 'full-guard-audit', ppeBilling = null, fetchImpl = fetch, nowMs = Date.now() } = {}) {
  const packages = parsePackageManifest(payload);
  if (packages.length === 0) {
    return {
      mode,
      verdict: 'INVALID_INPUT',
      totalChecked: 0,
      phantomOrMissingCount: 0,
      newlyRegisteredSuspiciousCount: 0,
      osvHighCriticalCount: 0,
      copyleftBlockedCount: 0,
      findings: [{ pkg: 'MANIFEST', severity: 'INFO', code: 'EMPTY_MANIFEST', detail: 'Provide packages[] or rawManifestText (package.json / requirements.txt).' }],
      upgradeNote: UPGRADE_NOTE,
    };
  }

  const minPackageAgeDays = Math.max(0, Number(payload.minPackageAgeDays ?? 14));
  const blockCopyleftLicenses = payload.blockCopyleftLicenses;

  const allFindings = [];
  let resolvedPackages = packages.map((p) => ({ ...p, resolvedVersion: p.version }));
  let phantomOrMissingCount = 0;
  let newlyRegisteredSuspiciousCount = 0;
  let osvHighCriticalCount = 0;
  let copyleftBlockedCount = 0;

  // Step 1: Registry existence & age batch
  if (mode === 'full-guard-audit' || mode === 'registry-existence-age-batch') {
    if (ppeBilling) {
      const ch = await ppeBilling.charge('registry-existence-age-batch', 1);
      if (ch.eventChargeLimitReached) {
        return {
          mode,
          verdict: 'HALTED_BY_CHARGE_LIMIT',
          totalChecked: 0,
          phantomOrMissingCount: 0,
          newlyRegisteredSuspiciousCount: 0,
          osvHighCriticalCount: 0,
          copyleftBlockedCount: 0,
          findings: [],
          upgradeNote: UPGRADE_NOTE,
        };
      }
    }
    const regRes = await runRegistryExistenceAgeBatch(packages, { fetchImpl, minPackageAgeDays, nowMs });
    resolvedPackages = regRes.resolvedPackages;
    phantomOrMissingCount = regRes.phantomOrMissingCount;
    newlyRegisteredSuspiciousCount = regRes.newlyRegisteredSuspiciousCount;
    allFindings.push(...regRes.findings);
  } else if (mode === 'license-contamination-audit') {
    // Hydrate license metadata silently when called standalone
    const regRes = await runRegistryExistenceAgeBatch(packages, { fetchImpl, minPackageAgeDays, nowMs });
    resolvedPackages = regRes.resolvedPackages;
  }

  // Step 2: OSV.dev batch CVE query
  if (mode === 'full-guard-audit' || mode === 'osv-cve-query') {
    let proceedOsv = true;
    if (ppeBilling) {
      const ch = await ppeBilling.charge('osv-cve-query', 1);
      if (ch.eventChargeLimitReached) proceedOsv = false;
    }
    if (proceedOsv) {
      const osvRes = await runOsvCveQueryBatch(resolvedPackages, { fetchImpl });
      osvHighCriticalCount = osvRes.osvHighCriticalCount;
      allFindings.push(...osvRes.findings);
    }
  }

  // Step 3: SPDX license contamination check
  if (mode === 'full-guard-audit' || mode === 'license-contamination-audit') {
    let proceedLic = true;
    if (ppeBilling) {
      const ch = await ppeBilling.charge('license-contamination-audit', 1);
      if (ch.eventChargeLimitReached) proceedLic = false;
    }
    if (proceedLic) {
      const licRes = auditLicenses(resolvedPackages, { blockCopyleftLicenses });
      copyleftBlockedCount = licRes.copyleftBlockedCount;
      allFindings.push(...licRes.findings);
    }
  }

  const verdict = allFindings.length > 0 ? 'BLOCK' : 'PASS';
  return {
    mode,
    verdict,
    totalChecked: packages.length,
    phantomOrMissingCount,
    newlyRegisteredSuspiciousCount,
    osvHighCriticalCount,
    copyleftBlockedCount,
    findings: allFindings,
    upgradeNote: UPGRADE_NOTE,
  };
}
