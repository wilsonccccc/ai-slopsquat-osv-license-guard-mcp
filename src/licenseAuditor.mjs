/**
 * SPDX Copyleft Commercial-Contamination Auditor (GPL / AGPL / SSPL).
 */

const DEFAULT_BLOCKED_LICENSES = ['GPL-3.0', 'AGPL-3.0', 'SSPL-1.0'];

export function auditLicenses(resolvedPackages, { blockCopyleftLicenses = DEFAULT_BLOCKED_LICENSES } = {}) {
  const blockedList = Array.isArray(blockCopyleftLicenses) && blockCopyleftLicenses.length > 0
    ? blockCopyleftLicenses.map((l) => String(l).trim().toUpperCase())
    : DEFAULT_BLOCKED_LICENSES;

  const findings = [];
  for (const pkg of resolvedPackages) {
    if (pkg.exists === false) continue;
    const licRaw = String(pkg.license || '').trim();
    const licUpper = licRaw.toUpperCase();
    if (!licUpper || licUpper === 'UNKNOWN') continue;

    // Normalize common SPDX tokens and PyPI classifier prose
    const matched = blockedList.find((blk) => {
      const basePrefix = blk.replace(/-(OR-LATER|ONLY)$/i, '');
      return licUpper.includes(blk) || licUpper.includes(basePrefix);
    });
    if (matched) {
      findings.push({
        pkg: `${pkg.name}@${pkg.resolvedVersion || pkg.version}`,
        ecosystem: pkg.ecosystem,
        severity: 'HIGH',
        code: 'COPYLEFT_LICENSE_BLOCKED',
        license: licRaw,
        detail: `Package carries copyleft license "${licRaw}" matching blocked policy "${matched}" (commercial proprietary contamination risk).`,
      });
    }
  }

  return {
    copyleftBlockedCount: findings.length,
    findings,
  };
}
