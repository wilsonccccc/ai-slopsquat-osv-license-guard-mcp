/**
 * Read-only registry existence, ETARGET version verification, and slopsquatting age checker.
 */

function daysSinceIso(isoStr, nowMs = Date.now()) {
  const ts = Date.parse(isoStr || '');
  if (!Number.isFinite(ts)) return null;
  return Math.max(0, Math.floor((nowMs - ts) / 86400000));
}

function encodeNpmPackage(name) {
  if (name.startsWith('@')) {
    return '@' + encodeURIComponent(name.slice(1));
  }
  return encodeURIComponent(name);
}

async function fetchJsonSafe(url, { fetchImpl = fetch, timeoutMs = 5000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    if (res.status === 404) return { status: 404, data: null };
    if (!res.ok) return { status: res.status, data: null };
    return { status: res.status, data: await res.json() };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkSinglePackageRegistry(pkg, { fetchImpl = fetch, minPackageAgeDays = 14, nowMs = Date.now() } = {}) {
  const findings = [];
  let resolvedVersion = pkg.version;
  let license = 'UNKNOWN';
  let ageDays = null;

  if (pkg.ecosystem === 'pypi') {
    const url = `https://pypi.org/pypi/${encodeURIComponent(pkg.name)}/json`;
    const { status, data } = await fetchJsonSafe(url, { fetchImpl });
    if (status === 404 || !data) {
      findings.push({
        pkg: pkg.name,
        ecosystem: 'pypi',
        severity: 'CRITICAL',
        code: 'PHANTOM_PACKAGE_404',
        detail: `Package "${pkg.name}" does not exist on PyPI (likely AI hallucination or unregistered slopsquat target).`,
      });
      return { ...pkg, exists: false, versionExists: false, ageDays: null, license, findings };
    }

    const releases = data.releases && typeof data.releases === 'object' ? data.releases : {};
    const allDates = Object.values(releases)
      .flat()
      .map((f) => f?.upload_time_iso_8601)
      .filter(Boolean)
      .sort();
    ageDays = allDates.length > 0 ? daysSinceIso(allDates[0], nowMs) : null;

    if (pkg.version === 'latest') {
      resolvedVersion = data.info?.version || Object.keys(releases).pop() || 'latest';
    }
    const versionExists = pkg.version === 'latest' ? true : Boolean(releases[pkg.version]);
    if (!versionExists) {
      findings.push({
        pkg: `${pkg.name}==${pkg.version}`,
        ecosystem: 'pypi',
        severity: 'CRITICAL',
        code: 'PHANTOM_VERSION_ETARGET',
        detail: `PyPI package "${pkg.name}" exists, but version "${pkg.version}" was never published.`,
      });
    }

    if (ageDays !== null && ageDays < minPackageAgeDays) {
      findings.push({
        pkg: pkg.name,
        ecosystem: 'pypi',
        severity: 'HIGH',
        code: 'NEWLY_REGISTERED_SLOPSQUAT_RISK',
        detail: `PyPI package "${pkg.name}" is only ${ageDays} day(s) old (< ${minPackageAgeDays}d threshold); inspect maintainer before install.`,
      });
    }

    license = String(data.info?.license || (Array.isArray(data.info?.classifiers) ? data.info.classifiers.join(' ') : 'UNKNOWN'));
    return { ...pkg, resolvedVersion, exists: true, versionExists, ageDays, license, findings };
  }

  // Default: npm registry
  const url = `https://registry.npmjs.org/${encodeNpmPackage(pkg.name)}`;
  const { status, data } = await fetchJsonSafe(url, { fetchImpl });
  if (status === 404 || !data) {
    findings.push({
      pkg: pkg.name,
      ecosystem: 'npm',
      severity: 'CRITICAL',
      code: 'PHANTOM_PACKAGE_404',
      detail: `Package "${pkg.name}" does not exist on registry.npmjs.org (likely AI hallucination or slopsquatting target).`,
    });
    return { ...pkg, exists: false, versionExists: false, ageDays: null, license, findings };
  }

  const versionsObj = data.versions && typeof data.versions === 'object' ? data.versions : {};
  const availableVersions = Object.keys(versionsObj);
  ageDays = data.time?.created ? daysSinceIso(data.time.created, nowMs) : null;

  if (pkg.version === 'latest') {
    resolvedVersion = data['dist-tags']?.latest || availableVersions[availableVersions.length - 1] || 'latest';
  }

  // Direct match OR simple prefix match when user specified ^major / ~major.minor
  let versionExists = Boolean(versionsObj[resolvedVersion]);
  if (!versionExists && pkg.rawVersion && /^[~^]/.test(pkg.rawVersion)) {
    const majorMinor = resolvedVersion.split('.').slice(0, pkg.rawVersion.startsWith('^') ? 1 : 2).join('.');
    const matched = availableVersions.filter((v) => v.startsWith(majorMinor + '.') || v === resolvedVersion);
    if (matched.length > 0) {
      resolvedVersion = matched[matched.length - 1];
      versionExists = true;
    }
  }

  if (!versionExists) {
    findings.push({
      pkg: `${pkg.name}@${pkg.version}`,
      ecosystem: 'npm',
      severity: 'CRITICAL',
      code: 'PHANTOM_VERSION_ETARGET',
      detail: `npm package "${pkg.name}" exists, but version "${pkg.version}" was never published (npm ETARGET).`,
    });
  }

  if (ageDays !== null && ageDays < minPackageAgeDays) {
    findings.push({
      pkg: pkg.name,
      ecosystem: 'npm',
      severity: 'HIGH',
      code: 'NEWLY_REGISTERED_SLOPSQUAT_RISK',
      detail: `npm package "${pkg.name}" was created ${ageDays} day(s) ago (< ${minPackageAgeDays}d threshold); possible slopsquatting lure.`,
    });
  }

  const verMeta = versionsObj[resolvedVersion] || versionsObj[data['dist-tags']?.latest] || {};
  const rawLic = verMeta.license ?? data.license ?? 'UNKNOWN';
  license = typeof rawLic === 'string' ? rawLic : String(rawLic?.type || 'UNKNOWN');

  return { ...pkg, resolvedVersion, exists: true, versionExists, ageDays, license, findings };
}

export async function runRegistryExistenceAgeBatch(packages, opts = {}) {
  const results = await Promise.all(packages.map((p) => checkSinglePackageRegistry(p, opts)));
  const findings = results.flatMap((r) => r.findings);
  return {
    resolvedPackages: results,
    findings,
    phantomOrMissingCount: findings.filter((f) => f.code === 'PHANTOM_PACKAGE_404' || f.code === 'PHANTOM_VERSION_ETARGET').length,
    newlyRegisteredSuspiciousCount: findings.filter((f) => f.code === 'NEWLY_REGISTERED_SLOPSQUAT_RISK').length,
  };
}
