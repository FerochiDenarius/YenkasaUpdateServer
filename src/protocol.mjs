export function canonicalJson(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key =>
      JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export const slug = /^[a-z0-9][a-z0-9-]{0,63}$/;
export const sha256 = /^[a-f0-9]{64}$/;
const sha512Base64 = /^[A-Za-z0-9+/]{86}==$/;
export function validSha512(value) {
  if (typeof value !== 'string' || !sha512Base64.test(value)) return false;
  try {
    const decoded = atob(value);
    return decoded.length === 64 && btoa(decoded) === value;
  } catch {
    return false;
  }
}
export const platform = (os, arch) =>
  (os === 'windows' && arch === 'x64') ||
  (os === 'macos' && ['x64', 'arm64'].includes(arch));

export function version(value) {
  if (typeof value !== 'string' || value.length > 100) return null;
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(value);
  if (!match) return null;
  const preview = match[4]?.split('.') ?? [];
  if (preview.some(part => /^0\d+$/.test(part))) return null;
  return { core: match.slice(1, 4).map(BigInt), preview };
}

export function compare(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a.core[i] !== b.core[i]) return a.core[i] > b.core[i] ? 1 : -1;
  }
  if (!a.preview.length || !b.preview.length) return Math.sign(b.preview.length - a.preview.length);
  for (let i = 0; i < Math.min(a.preview.length, b.preview.length); i++) {
    const x = a.preview[i], y = b.preview[i];
    if (x === y) continue;
    if (/^\d+$/.test(x)) return /^\d+$/.test(y) && BigInt(x) > BigInt(y) ? 1 : -1;
    return /^\d+$/.test(y) || x > y ? 1 : -1;
  }
  return Math.sign(a.preview.length - b.preview.length);
}
export const partSize = 16 * 1024 * 1024;
export const maxParts = 32;
