// Passive leak scanner: looks only at JavaScript the page itself loads (and source maps it points to).
// Never sends found keys anywhere and never uses them; values are masked in every report.

const { safeFetch, cancelBody } = require('./netguard');

const MAX_SCRIPT_BYTES = 6 * 1024 * 1024;
const MAX_TOTAL_BYTES = 20 * 1024 * 1024;

function b64json(part) {
  try { return JSON.parse(Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch { return null; }
}

const mask = (s) => (s.length <= 14 ? `${s.slice(0, 4)}…` : `${s.slice(0, 8)}…${s.slice(-4)}`);

// kind -> { level, re }. "crit" = a secret that must never reach the browser.
const PATTERNS = [
  ['supabaseSecret', 'crit', /\bsb_secret_[A-Za-z0-9_-]{20,}/g],
  ['stripeSecret', 'crit', /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}/g],
  ['stripeTest', 'warn', /\bsk_test_[0-9A-Za-z]{20,}/g],
  ['openai', 'crit', /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/g],
  ['anthropic', 'crit', /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{30,}/g],
  ['aws', 'crit', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['github', 'crit', /\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}/g],
  ['telegramBot', 'crit', /\b\d{8,11}:AA[0-9A-Za-z_-]{33}\b/g],
  ['sendgrid', 'crit', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g],
  ['slack', 'crit', /\bxox[baprs]-[A-Za-z0-9-]{20,}/g],
  // The header alone is not a leak: crypto libraries (jose, node-forge, openpgp) carry it as plain text. Key data must follow.
  ['privateKey', 'crit', /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----(?=(?:(?!-----)[\s\S]){0,400}?[A-Za-z0-9+/]{40})/g],
  ['googleKey', 'warn', /\bAIza[0-9A-Za-z_-]{35}\b/g],
];
// Obvious samples from docs and templates.
const PLACEHOLDER_RE = /YOUR_|EXAMPLE|PLACEHOLDER|REPLACE_ME|DUMMY|x{6,}|00000000/i;
const isPlaceholder = (v) => PLACEHOLDER_RE.test(v) || v.includes('XXXX');
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
const SUPA_URL_RE = /https:\/\/([a-z0-9]{20})\.supabase\.co/g;
const SUPA_PUB_RE = /\bsb_publishable_[A-Za-z0-9_-]{20,}/g;
const FROM_RE = /\.from\(\s*["'`]([A-Za-z_][A-Za-z0-9_]{0,62})["'`]\s*\)/g;
const MAP_RE = /\/[/*][#@]\s*sourceMappingURL=([^\s*'"]+)/g;

// Scans one script body. Returns { findings, supabase: { urls, anonKeys, tables } }.
function scanText(text, source) {
  const findings = [];
  const seen = new Set();
  const push = (kind, level, value) => {
    const key = `${kind}:${value}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ kind, level, masked: mask(value), source, fingerprint: `${kind}:${mask(value)}` });
  };
  for (const [kind, level, re] of PATTERNS) for (const m of text.matchAll(re)) if (kind === 'privateKey' || !isPlaceholder(m[0])) push(kind, level, m[0]);
  const supa = { urls: new Set(), anonKeys: new Set(), tables: new Set() };
  for (const m of text.matchAll(JWT_RE)) {
    const payload = b64json(m[0].split('.')[1]);
    if (!payload) continue;
    if (payload.role === 'service_role') push('supabaseServiceRole', 'crit', m[0]);
    else if (payload.role === 'anon' && /supabase/.test(payload.iss || '')) supa.anonKeys.add(m[0]);
  }
  for (const m of text.matchAll(SUPA_PUB_RE)) supa.anonKeys.add(m[0]);
  for (const m of text.matchAll(SUPA_URL_RE)) supa.urls.add(m[0]);
  if (supa.urls.size) for (const m of text.matchAll(FROM_RE)) supa.tables.add(m[1]);
  const map = [...text.slice(-2000).matchAll(MAP_RE)].pop();
  return { findings, supa, sourceMap: map && !map[1].startsWith('data:') ? map[1] : null };
}

// scripts: [{ url, text }] collected from the page. fetchFn is injectable for tests.
async function scanLeaks(scripts, { fetchFn = safeFetch } = {}) {
  const findings = [];
  const seen = new Set();
  const supabase = { urls: new Set(), anonKeys: new Set(), tables: new Set() };
  const maps = [];
  let total = 0;
  for (const s of scripts) {
    if (!s.text || s.text.length > MAX_SCRIPT_BYTES) continue;
    total += s.text.length;
    if (total > MAX_TOTAL_BYTES) break;
    const r = scanText(s.text, s.url);
    for (const f of r.findings) if (!seen.has(f.fingerprint)) { seen.add(f.fingerprint); findings.push(f); }
    for (const k of ['urls', 'anonKeys', 'tables']) r.supa[k].forEach((v) => supabase[k].add(v));
    if (r.sourceMap && /^https?:/.test(s.url)) {
      try {
        const map = new URL(r.sourceMap, s.url);
        if (/^https?:$/.test(map.protocol)) maps.push(map.href);
      } catch { /* bad url */ }
    }
  }
  // Public source maps hand out the original source code. Check at most 5, only ones the page points to.
  const exposedMaps = [];
  for (const href of [...new Set(maps)].slice(0, 5)) {
    try {
      const res = await fetchFn(href, { method: 'HEAD', signal: AbortSignal.timeout(8000) });
      await cancelBody(res);
      if (res.ok && !/text\/html/i.test(res.headers.get('content-type') || '')) exposedMaps.push(href);
    } catch { /* unreachable is fine */ }
  }
  return {
    findings,
    exposedMaps,
    supabase: { urls: [...supabase.urls], anonKeys: [...supabase.anonKeys], tables: [...supabase.tables].slice(0, 40) },
  };
}

module.exports = { scanText, scanLeaks, mask, PATTERNS, MAX_SCRIPT_BYTES, MAX_TOTAL_BYTES };
