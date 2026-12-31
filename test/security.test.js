// Security rules of the action. Needs no browser, no packages and no internet.
const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
delete process.env.ALLOW_PRIVATE_HOSTS;
const guard = require('../src/netguard');
const checker = require('../src/checker');
const { diagnose } = checker;
const { scanText, scanLeaks } = require('../src/leaks');
const run = require('../run');

const { isPrivateIp, normalizeUrl, assertPublicHost, safeFetch, _impl } = guard;
const real = { ..._impl };
const response = (status, headers = {}, log = []) => ({ status, ok: status < 300, headers: { get: (n) => headers[n.toLowerCase()] ?? null }, body: { cancel: async () => { log.push('cancel'); } } });

(async () => {
  // --- addresses
  for (const ip of ['0.0.0.0', '10.1.2.3', '100.64.0.1', '100.127.255.255', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.0.0.1', '192.0.2.1',
    '192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.7', '203.0.113.9', '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', '[::1]', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fe80::1%eth0', 'fec0::1', 'ff02::1', '100::1', '2001:db8::1', '2001::1', '3fff::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a9fe:a9fe', '::ffff:ac10:1', '0:0:0:0:0:ffff:7f00:1', '::ffff:0:7f00:1', '::127.0.0.1', '::7f00:1',
    '64:ff9b::7f00:1', '64:ff9b::10.0.0.1', '64:ff9b:1::1', '2002:7f00:1::', '2002:a9fe:a9fe::1',
    '', 'nonsense', '127.1', '0x7f.0.0.1', null, undefined]) assert.strictEqual(isPrivateIp(ip), true, String(ip));
  for (const ip of ['8.8.8.8', '1.1.1.1', '100.63.255.255', '100.128.0.1', '172.15.0.1', '172.32.0.1', '192.0.1.1', '192.0.78.24', '198.17.0.1', '198.20.0.1', '198.51.44.8', '203.0.178.1', '223.255.255.255',
    '2606:4700:4700::1111', '2a00:1450:4001:81b::200e', '2001:4860:4860::8888', '::ffff:8.8.8.8', '::ffff:808:808', '64:ff9b::808:808', '2002:808:808::1']) assert.strictEqual(isPrivateIp(ip), false, ip);

  // --- URLs
  for (const u of ['file:///etc/passwd', 'ftp://example.com/', 'javascript://example.com/%0aalert(1)', 'gopher://example.com', '', 'nothing here']) assert.strictEqual(normalizeUrl(u), null, u);
  assert.strictEqual(normalizeUrl('example.com/a').href, 'https://example.com/a');
  _impl.lookup = (h, o, cb) => (h === 'nx.test' ? cb(Object.assign(new Error('nx'), { code: 'ENOTFOUND' }))
    : cb(null, h === 'mixed.test' ? [{ address: '8.8.8.8', family: 4 }, { address: '10.0.0.1', family: 4 }] : h === 'inside.test' ? [{ address: '::ffff:7f00:1', family: 6 }] : [{ address: '93.184.215.14', family: 4 }]));
  for (const u of ['http://localhost/', 'http://localhost./', 'http://a.localhost/', 'http://printer.local/', 'http://metadata.google.internal/', 'http://metadata.google.internal./',
    'http://127.0.0.1/', 'http://2130706433/', 'http://0x7f.1/', 'http://127.1/', 'http://[::1]/', 'http://[::ffff:7f00:1]/', 'http://[::ffff:169.254.169.254]/', 'http://mixed.test/', 'http://inside.test/']) {
    await assert.rejects(assertPublicHost(u), { code: 'PRIVATE_HOST' }, u);
  }
  for (const u of ['file:///etc/passwd', 'ftp://example.com/', 'not a url']) await assert.rejects(assertPublicHost(u), { code: 'BAD_URL' }, u);
  await assertPublicHost('https://example.com/');
  await assertPublicHost(new URL('https://192.0.78.24/'));

  // --- redirects: every hop is checked, bodies are closed
  let calls = [];
  let log = [];
  _impl.request = async (url, o) => { calls.push(url); assert.strictEqual(o.redirect, 'manual'); return response(302, { location: 'http://169.254.169.254/latest/meta-data/' }, log); };
  await assert.rejects(safeFetch('https://example.com/start'), { code: 'PRIVATE_HOST' });
  assert.deepStrictEqual([calls, log], [['https://example.com/start'], ['cancel']]);
  for (const to of ['file:///etc/passwd', 'http://localhost./', 'http://[::ffff:a9fe:a9fe]/']) {
    _impl.request = async () => response(301, { location: to });
    await assert.rejects(safeFetch('https://example.com/'), /PRIVATE_HOST|BAD_URL/, to);
  }
  calls = [];
  _impl.request = async (url) => { calls.push(url); return url.endsWith('/b') ? response(200) : response(307, { location: '/b' }); };
  assert.strictEqual((await safeFetch('https://example.com/a')).status, 200);
  assert.deepStrictEqual(calls, ['https://example.com/a', 'https://example.com/b']);
  calls = [];
  _impl.request = async (url) => { calls.push(url); return response(302, { location: '/again' }); };
  await assert.rejects(safeFetch('https://example.com/'), { code: 'TOO_MANY_REDIRECTS' });
  assert.strictEqual(calls.length, 6);

  // --- DNS rebinding on a real socket: public for the check, 127.0.0.1 for the connection
  let hits = 0;
  const secret = http.createServer((q, r) => { hits += 1; r.end('secret'); });
  await new Promise((ok) => secret.listen(0, '127.0.0.1', ok));
  _impl.request = real.request;
  let asked = 0;
  _impl.lookup = (h, o, cb) => { asked += 1; cb(null, [{ address: asked === 1 ? '93.184.215.14' : '127.0.0.1', family: 4 }]); };
  await assert.rejects(safeFetch(`http://rebind.test:${secret.address().port}/`), { code: 'PRIVATE_HOST' });
  assert.deepStrictEqual([asked, hits], [2, 0]);

  // --- links, on a real local server
  process.env.ALLOW_PRIVATE_HOSTS = '1';
  _impl.lookup = real.lookup;
  const seen = [];
  const site = http.createServer((q, r) => {
    seen.push(`${q.method} ${q.url}`);
    if (q.url === '/nohead') { r.statusCode = q.method === 'HEAD' ? 404 : 200; return r.end('ok'); }
    if (q.url === '/dead') { r.statusCode = 404; return r.end(); }
    if (q.url === '/guarded') { r.statusCode = 403; return r.end(); }
    if (q.url === '/moved') { r.writeHead(302, { location: '/ok' }); return r.end(); }
    if (q.url === '/endless') { r.writeHead(200, { 'content-type': 'text/plain' }); const t = setInterval(() => r.write('x'.repeat(1000)), 5); return r.on('close', () => clearInterval(t)); }
    r.writeHead(200, { 'content-type': q.url.endsWith('.txt') ? 'text/plain' : 'text/html; charset=utf-8' });
    return r.end('<html>');
  });
  await new Promise((ok) => site.listen(0, '127.0.0.1', ok));
  const at = (p) => `http://127.0.0.1:${site.address().port}${p}`;
  const broken = await checker.checkLinks(['/ok', '/ok#a', '/ok#b', '/nohead', '/dead', '/guarded', '/moved'].map(at));
  assert.deepStrictEqual(broken, [{ link: at('/dead'), status: 404 }]);
  assert.strictEqual(seen.filter((x) => x === 'HEAD /ok').length, 2, 'once for the link, once for the redirect');
  assert.strictEqual(await checker.checkTextAssetMissing(at('/robots.txt')), false);
  assert.strictEqual(await checker.checkTextAssetMissing(at('/sitemap.xml')), true, 'an SPA answers with its HTML');
  assert.strictEqual(await checker.checkTextAssetMissing(at('/dead')), true);
  const t0 = Date.now();
  assert.strictEqual(await checker.checkTextAssetMissing(at('/endless')), false);
  assert.ok(Date.now() - t0 < 3000, 'an endless body is not awaited');
  delete process.env.ALLOW_PRIVATE_HOSTS;
  assert.deepStrictEqual(await checker.checkLinks(['http://localhost:3000/']), [{ link: 'http://localhost:3000/', status: 'private address' }]);
  for (const s of [secret, site]) { s.close(); s.closeAllConnections(); }

  // --- browser request filter
  let lookups = 0;
  _impl.lookup = (h, o, cb) => { lookups += 1; cb(null, [{ address: h === 'bad.test' ? '10.0.0.1' : '8.8.8.8', family: 4 }]); };
  const filter = checker.requestFilter();
  const verdict = async (url) => { let v; await filter({ request: () => ({ url: () => url }), continue: () => { v = 'go'; }, abort: () => { v = 'stop'; } }); return v; };
  for (const u of ['data:image/png;base64,AA', 'blob:https://a/1', 'about:blank', 'https://good.test/1', 'https://good.test/2']) assert.strictEqual(await verdict(u), 'go', u);
  for (const u of ['file:///etc/passwd', 'ftp://good.test/', 'http://169.254.169.254/', 'http://bad.test/', 'http://localhost:8080/']) assert.strictEqual(await verdict(u), 'stop', u);
  assert.strictEqual(lookups, 2, 'one lookup per host');

  // --- keys. Samples are glued together so that secret scanners do not trip over this file.
  const kinds = (x) => scanText(x, 's').findings.map((f) => f.kind);
  const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB';
  const pem = (name, extra = '') => `-----BEGIN ${name}-----\\n${extra}${body}`;
  for (const n of ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY']) assert.deepStrictEqual(kinds(pem(n)), ['privateKey'], n);
  assert.deepStrictEqual(kinds(pem('PGP PRIVATE KEY BLOCK', 'Version: GnuPG v2\\n\\n')), ['privateKey']);
  assert.deepStrictEqual(kinds(pem('RSA PRIVATE KEY', 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n')), ['privateKey']);
  assert.deepStrictEqual(kinds(pem('PUBLIC KEY')), []);
  assert.deepStrictEqual(kinds('if(e.indexOf("-----BEGIN PRIVATE KEY-----")!==0)throw new TypeError("bad pem");return e.replace(/x/g,"")'), [], 'library code is not a leak');
  const tail = 'AbCdEfGhIjKlMnOpQrStUvWyZ12345678';
  for (const id of ['12345678', '1234567890', '12345678901']) assert.deepStrictEqual(kinds(`"${id}:AA${tail}"`), ['telegramBot'], id);
  const stripe = 'sk_' + 'live_';
  assert.deepStrictEqual(kinds(`${stripe}4eC39HqLyjWDarjtT1zdp7dc`), ['stripeSecret']);
  for (const v of ['YOUR_KEY_HERE_1234567890', 'xxxxxxxxxxxxxxxxxxxxxxxx', 'XXXXabcdefabcdefabcdefab', '000000000000000000000000']) assert.deepStrictEqual(kinds(stripe + v), [], v);
  assert.deepStrictEqual(kinds('AKIA' + 'IOSFODNN7EXAMPLE'), []);

  // --- source maps
  assert.strictEqual(scanText(`code\n//# sourceMappingURL=app.js.map\n/*${' '.repeat(1200)}*/`, 's').sourceMap, 'app.js.map', 'further than 600 characters from the end');
  assert.strictEqual(scanText('//# sourceMappingURL=old.map\n//# sourceMappingURL=new.map', 's').sourceMap, 'new.map');
  const asked2 = [];
  log = [];
  const maps = await scanLeaks([
    { url: 'https://ex.com/a.js', text: '//# sourceMappingURL=a.js.map' }, { url: 'https://ex.com/b.js', text: '//# sourceMappingURL=file:///etc/passwd' },
  ], { fetchFn: async (u) => { asked2.push(u); return response(200, { 'content-type': 'application/json' }, log); } });
  assert.deepStrictEqual([asked2, maps.exposedMaps, log], [['https://ex.com/a.js.map'], ['https://ex.com/a.js.map'], ['cancel']]);
  calls = [];
  _impl.request = async (url) => { calls.push(url); return response(200); };
  const inner = await scanLeaks([{ url: 'https://ex.com/a.js', text: '//# sourceMappingURL=http://169.254.169.254/x.map' }]);
  assert.deepStrictEqual([calls, inner.exposedMaps], [[], []], 'the guard is the default');

  // --- report
  const page = (o) => ({ finalUrl: 'https://ex.com/', status: 200, mixed: [], consoleErrors: [], failedRequests: [], loadMs: 500, viewportMeta: true, title: 'T', links: [], headers: {}, ...o });
  const dx = (o) => diagnose({ desktop: page(), mobile: page(), brokenLinks: [], linksChecked: 0, ...o }, 'en');
  assert.ok(!dx({}).codes.includes('mixed'));
  assert.ok(dx({ mobile: page({ mixed: ['http://a/1'] }) }).codes.includes('mixed'), 'mixed content seen only on the phone counts');
  assert.ok(dx({ desktop: page({ mixed: ['http://a/1'] }), mobile: page({ mixed: ['http://a/1', 'http://a/2'] }) }).warn.some((x) => /2 resource/.test(x)));
  for (const mobile of [undefined, null, { error: 'TIMEOUT' }]) assert.ok(dx({ mobile }).codes.includes('mobileFail'));

  // --- run.js: site text cannot become a workflow command or markup, typos in settings fail
  const out = () => { const o = { lines: [], errors: [] }; return { o, log: (x) => o.lines.push(x), error: (x) => o.errors.push(x) }; };
  checker.runCheck = async () => { throw new Error('boom 100%\n::set-output name=x::y\r'); };
  let c = out();
  assert.strictEqual(await run.main({ INPUT_URL: 'https://ex.com' }, c), 1);
  assert.deepStrictEqual(c.o.errors, ['::error::Could not check https://ex.com: boom 100%25%0A::set-output name=x::y%0D']);
  const md = run.summaryMd('https://ex.com/`<img src=x>`\n# hi', { score: 50, crit: ['a\n::error::b <script>&'], warn: [], leaks: [{ kind: 'k', masked: 'ab`c\nd', level: 'crit' }] });
  assert.ok(md.includes("Checked: `https://ex.com/'<img src=x>' # hi`"), md);
  assert.ok(md.includes('- a ::error::b &lt;script&gt;&amp;'));
  assert.ok(md.includes("- k: `ab'c d` (crit)"));
  assert.ok(!/^::/m.test(md));
  let ran = 0;
  checker.runCheck = async () => { ran += 1; return { desktop: { finalUrl: 'https://ex.com/' } }; };
  checker.diagnose = () => ({ score: 90, crit: [], warn: [], leaks: [] });
  for (const bad of ['8O', '-1', '101', 'NaN', '1e9', 'Infinity']) { c = out(); assert.strictEqual(await run.main({ INPUT_URL: 'https://ex.com', INPUT_MIN_SCORE: bad }, c), 1, bad); assert.match(c.o.errors[0], /min-score/); }
  for (const bad of ['no', '0', 'flase']) assert.strictEqual(await run.main({ INPUT_URL: 'https://ex.com', INPUT_FAIL_ON_LEAKS: bad }, out()), 1, bad);
  assert.strictEqual(ran, 0, 'nothing is checked with wrong settings');
  for (const good of [{}, { INPUT_MIN_SCORE: '' }, { INPUT_MIN_SCORE: ' 90 ' }, { INPUT_FAIL_ON_LEAKS: 'True' }]) assert.strictEqual(await run.main({ INPUT_URL: 'https://ex.com', ...good }, out()), 0, JSON.stringify(good));

  // --- repository rules
  const root = path.join(__dirname, '..');
  for (const f of ['action.yml', '.github/workflows/test.yml']) for (const m of fs.readFileSync(path.join(root, f), 'utf8').matchAll(/uses:\s*(\S+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/, `${f}: ${m[1]} is not pinned`);
  console.log('SECURITY TESTS PASSED');
})().catch((e) => { console.error(e); process.exit(1); });
