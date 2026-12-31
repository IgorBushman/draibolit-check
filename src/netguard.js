// Network guard against SSRF. The page under check decides where the checker goes next (redirects, links, scripts,
// source maps), so every request must stay on the public internet: never the runner itself, cloud metadata or a
// private network. No dependencies: the address is checked on the very DNS lookup the socket uses, so a hostile
// domain cannot answer "public" to the check and "127.0.0.1" to the connection (DNS rebinding).
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');

const allowPrivate = () => process.env.ALLOW_PRIVATE_HOSTS === '1'; // local tests only

function normalizeUrl(input) {
  let s = String(input || '').trim();
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(s);
  if (scheme && !/^https?$/i.test(scheme[1])) return null;
  const m = s.match(/(https?:\/\/[^\s]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?)/i);
  if (!m) return null;
  s = m[1];
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    return ['http:', 'https:'].includes(u.protocol) ? u : null;
  } catch {
    return null;
  }
}

const V4_BLOCKED = new net.BlockList();
for (const [ip, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4],
]) V4_BLOCKED.addSubnet(ip, bits, 'ipv4');

// "::ffff:7f00:1", "::1", "64:ff9b::10.0.0.1" -> eight 16-bit groups, whatever the spelling.
function v6groups(ip) {
  const dotted = /^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  const s = dotted ? `${dotted[1]}${((+dotted[2] << 8) | +dotted[3]).toString(16)}:${((+dotted[4] << 8) | +dotted[5]).toString(16)}` : ip;
  const [head, tail] = s.split('::');
  const parse = (x) => (x ? x.split(':').map((g) => parseInt(g, 16)) : []);
  const a = parse(head);
  if (tail === undefined) return a;
  const b = parse(tail);
  return [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill(0), ...b];
}

// true = must not be contacted. Anything unrecognised is refused.
function isPrivateIp(rawIp) {
  const ip = String(rawIp || '').replace(/^\[|\]$/g, '').replace(/%.*$/, '').toLowerCase();
  if (net.isIPv4(ip)) return V4_BLOCKED.check(ip, 'ipv4');
  if (!net.isIPv6(ip)) return true;
  const g = v6groups(ip);
  if (g.length !== 8 || g.some((x) => !(x >= 0 && x <= 0xffff))) return true;
  const v4 = (hi, lo) => isPrivateIp([hi >> 8, hi & 255, lo >> 8, lo & 255].join('.'));
  const zeros = (n) => g.slice(0, n).every((x) => x === 0);
  if (zeros(5) && g[5] === 0xffff) return v4(g[6], g[7]); // ::ffff:a.b.c.d, dotted or hex
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4(g[6], g[7]); // NAT64
  if (g[0] === 0x2002) return v4(g[1], g[2]); // 6to4
  // Only 2000::/3 is public. This refuses ::, ::1, ::a.b.c.d, 64:ff9b:1::/48, 100::/64, fc00::/7, fe80::/10, ff00::/8…
  if ((g[0] & 0xe000) !== 0x2000) return true;
  if (g[0] === 0x2001 && (g[1] < 0x200 || g[1] === 0xdb8)) return true; // Teredo and other special use, documentation
  return g[0] === 0x3fff && g[1] < 0x1000; // documentation
}

const fail = (code) => Object.assign(new Error(code), { code });

// dns.lookup that refuses a name if any of its addresses is private. Used by sockets directly.
function guardedLookup(hostname, options, callback) {
  module.exports._impl.lookup(hostname, { ...options, all: true, verbatim: true }, (err, list) => {
    if (err) return callback(err);
    if (!list.length || (!allowPrivate() && list.some((a) => isPrivateIp(a.address)))) return callback(fail('PRIVATE_HOST'));
    if (options && options.all) return callback(null, list);
    return callback(null, list[0].address, list[0].family);
  });
}

async function assertPublicHost(urlOrHref) {
  let u;
  try { u = urlOrHref instanceof URL ? urlOrHref : new URL(String(urlOrHref)); } catch { throw fail('BAD_URL'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw fail('BAD_URL');
  if (allowPrivate()) return;
  const host = u.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!host || host === 'localhost' || /\.(localhost|local|internal)$/.test(host)) throw fail('PRIVATE_HOST');
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw fail('PRIVATE_HOST');
    return;
  }
  await new Promise((ok, no) => { guardedLookup(host, { all: true }, (e) => (e ? no(e) : ok())); });
}

// One request without following redirects, in the shape of a fetch() response.
function request(url, { method = 'GET', headers = {}, signal } = {}) {
  return new Promise((ok, no) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(u, { method, headers: { accept: '*/*', 'user-agent': 'DrAIbolitBot', ...headers }, signal, lookup: guardedLookup, agent: false }, (res) => {
      res.on('error', () => {});
      const get = (name) => { const v = res.headers[name.toLowerCase()]; return v === undefined ? null : Array.isArray(v) ? v.join(', ') : v; };
      ok({ status: res.statusCode, ok: res.statusCode >= 200 && res.statusCode < 300, url, headers: { get }, body: { cancel: async () => { res.destroy(); } } });
    });
    req.on('error', no);
    req.end();
  });
}

const cancelBody = (res) => (res && res.body && res.body.cancel ? res.body.cancel().catch(() => {}) : undefined);

// Follows redirects by hand and checks the address on every hop.
async function safeFetch(rawUrl, options = {}, { maxRedirects = 5 } = {}) {
  let url = String(rawUrl);
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await assertPublicHost(url);
    const res = await module.exports._impl.request(url, { ...options, redirect: 'manual' });
    const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null;
    if (!location) return res;
    await cancelBody(res);
    url = new URL(location, url).href;
  }
  throw fail('TOO_MANY_REDIRECTS');
}

module.exports = { normalizeUrl, isPrivateIp, assertPublicHost, safeFetch, guardedLookup, cancelBody, _impl: { lookup: dns.lookup, request } };
