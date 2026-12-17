/**
 * Parse explicit package objects, package.json, or requirements.txt lines cleanly (max 50 per batch).
 */

export function normalizeSpecVersion(rawVer) {
  const s = String(rawVer || '').trim();
  if (!s || s === '*' || s.toLowerCase() === 'latest') return 'latest';
  return s.replace(/^[~^=<>!]+/, '').trim() || 'latest';
}

export function parsePackageManifest(payload = {}) {
  const defaultEco = ['npm', 'pypi'].includes(String(payload.ecosystem || '').toLowerCase())
    ? String(payload.ecosystem).toLowerCase()
    : 'npm';

  const list = [];
  if (Array.isArray(payload.packages)) {
    for (const item of payload.packages) {
      if (!item || !item.name) continue;
      const eco = ['npm', 'pypi'].includes(String(item.ecosystem || '').toLowerCase())
        ? String(item.ecosystem).toLowerCase()
        : defaultEco;
      list.push({
        name: String(item.name).trim(),
        version: normalizeSpecVersion(item.version),
        rawVersion: String(item.version || '').trim(),
        ecosystem: eco,
      });
    }
  }

  const rawText = typeof payload.rawManifestText === 'string' ? payload.rawManifestText.trim() : '';
  if (rawText) {
    if (rawText.startsWith('{')) {
      const pkgJson = JSON.parse(rawText);
      const blocks = [pkgJson.dependencies, pkgJson.devDependencies, pkgJson.optionalDependencies];
      for (const blk of blocks) {
        if (!blk || typeof blk !== 'object') continue;
        for (const [name, ver] of Object.entries(blk)) {
          list.push({
            name: String(name).trim(),
            version: normalizeSpecVersion(ver),
            rawVersion: String(ver || '').trim(),
            ecosystem: 'npm',
          });
        }
      }
    } else {
      for (const rawLine of rawText.split(/\r?\n/)) {
        const line = rawLine.split('#')[0].split(';')[0].trim();
        if (!line || line.startsWith('-')) continue;
        const m = line.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([^\s,]*)$/);
        if (m) {
          const pkgName = m[1].replace(/\[.*\]$/, '').trim();
          list.push({
            name: pkgName,
            version: normalizeSpecVersion(m[2]),
            rawVersion: m[2] || '',
            ecosystem: defaultEco === 'npm' ? 'pypi' : defaultEco,
          });
        }
      }
    }
  }

  const seen = new Set();
  const deduped = [];
  for (const pkg of list) {
    const key = `${pkg.ecosystem}:${pkg.name.toLowerCase()}@${pkg.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(pkg);
    if (deduped.length >= 50) break;
  }
  return deduped;
}
