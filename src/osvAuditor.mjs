/**
 * Batch OSV.dev CVE vulnerability checker (`POST https://api.osv.dev/v1/querybatch`).
 */

export async function runOsvCveQueryBatch(packages, { fetchImpl = fetch, timeoutMs = 6000 } = {}) {
  const queryable = packages.filter((p) => p.exists !== false && p.resolvedVersion && p.resolvedVersion !== 'latest');
  if (queryable.length === 0) {
    return { osvHighCriticalCount: 0, findings: [] };
  }

  const queries = queryable.map((p) => ({
    package: {
      name: p.name,
      ecosystem: p.ecosystem === 'pypi' ? 'PyPI' : 'npm',
    },
    version: p.resolvedVersion,
  }));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let data;
  try {
    const res = await fetchImpl('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries }),
    });
    if (!res.ok) {
      throw new Error(`OSV API HTTP ${res.status}`);
    }
    data = await res.json();
  } finally {
    clearTimeout(timer);
  }

  const results = Array.isArray(data?.results) ? data.results : [];
  const findings = [];
  queryable.forEach((pkg, idx) => {
    const vulns = Array.isArray(results[idx]?.vulns) ? results[idx].vulns : [];
    for (const v of vulns) {
      findings.push({
        pkg: `${pkg.name}@${pkg.resolvedVersion}`,
        ecosystem: pkg.ecosystem,
        severity: 'HIGH',
        code: 'OSV_CVE_FOUND',
        id: v.id || 'UNKNOWN_ADVISORY',
        detail: `Known OSV advisory ${v.id || ''} affecting ${pkg.name}@${pkg.resolvedVersion}.`,
      });
    }
  });

  return {
    osvHighCriticalCount: findings.length,
    findings,
  };
}
