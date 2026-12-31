// The same rules with a real Chromium: a redirect, a script or a WebSocket must not reach the runner's own network.
const assert = require('node:assert');
const http = require('node:http');
delete process.env.ALLOW_PRIVATE_HOSTS;
const { chromium } = require('playwright');
const guard = require('../src/netguard');
const { gated } = require('../src/gate');
const { requestFilter, runCheck, diagnose } = require('../src/checker');

const listen = (fn) => new Promise((ok) => { const s = http.createServer(fn); s.listen(0, '127.0.0.1', () => ok(s)); });

(async () => {
  let hits = 0;
  const secret = await listen((q, r) => { hits += 1; r.end('<title>secret</title>'); });
  secret.on('upgrade', (q, s) => { hits += 1; s.destroy(); });
  const inside = `127.0.0.1:${secret.address().port}`;
  const pub = await listen((q, r) => {
    if (q.url === '/jump') { r.writeHead(302, { location: `http://${inside}/` }); return r.end(); }
    r.setHeader('content-type', 'text/html');
    return r.end(`<title>public</title><img src="http://${inside}/a.png"><img src="/jump"><script>new WebSocket('ws://${inside}/s')</script>`);
  });
  const port = pub.address().port;

  // site.test stands for a public site: allowed by the check, served by the local server.
  const real = guard._impl.lookup;
  const launch = { executablePath: process.env.CHROMIUM_PATH || undefined, args: ['--no-sandbox'] };
  const visit = async (options, url) => {
    const browser = await chromium.launch(options);
    try {
      const page = await browser.newPage();
      await page.route('**/*', requestFilter());
      const title = await page.goto(url, { timeout: 20000 }).then(() => page.title(), (e) => String(e.message));
      await page.waitForTimeout(500);
      return title;
    } finally { await browser.close(); }
  };

  // Without the gate the filter alone is walked around, so this test is real.
  guard._impl.lookup = (h, o, cb) => cb(null, [{ address: '93.184.215.14', family: 4 }]);
  await visit({ ...launch, args: [...launch.args, '--host-resolver-rules=MAP site.test 127.0.0.1'] }, `http://site.test:${port}/jump`);
  assert.ok(hits > 0, 'the attack works without the gate');
  hits = 0;

  // With the gate: the first connection to site.test goes to our server, nothing else gets through.
  const net = require('node:net');
  const connect = net.connect;
  net.connect = (o, ...rest) => (o && o.host === '93.184.215.14' ? connect({ host: '127.0.0.1', port: o.port }, ...rest) : connect(o, ...rest));
  const options = await gated(launch);
  assert.strictEqual(await visit(options, `http://site.test:${port}/`), 'public');
  assert.match(await visit(options, `http://site.test:${port}/jump`), /ERR_SOCKS_CONNECTION|ERR_PROXY/);
  const bare = await chromium.launch(options); // even with no filter at all
  const page = await bare.newPage();
  for (const u of [`http://${inside}/`, `http://localhost:${secret.address().port}/`, `http://[::ffff:7f00:1]:${secret.address().port}/`]) await assert.rejects(page.goto(u, { timeout: 20000 }), undefined, u);
  await bare.close();
  assert.strictEqual(hits, 0, 'nothing reached the internal server');
  net.connect = connect;
  guard._impl.lookup = real;

  // A whole checkup of an ordinary page.
  process.env.ALLOW_PRIVATE_HOSTS = '1';
  const site = await listen((q, r) => {
    if (q.url === '/app.js') { r.setHeader('content-type', 'text/javascript'); return r.end(`const k="${'sk_' + 'live_'}4eC39HqLyjWDarjtT1zdp7dc";\n//# sourceMappingURL=app.js.map`); }
    if (q.url === '/app.js.map') { r.setHeader('content-type', 'application/json'); return r.end('{}'); }
    if (q.url === '/gone') { r.statusCode = 404; return r.end(); }
    r.setHeader('content-type', 'text/html');
    return r.end('<html lang="en"><head><title>Shop</title><meta name="viewport" content="width=device-width"></head><body><h1>Hi</h1><a href="/gone">x</a><a href="/#top">y</a><script src="/app.js"></script></body></html>');
  });
  const base = `http://127.0.0.1:${site.address().port}/`;
  const result = await runCheck(base);
  assert.ok(!result.error, result.error);
  const dx = diagnose(result, 'en');
  for (const code of ['broken', 'leakSecret', 'sourceMaps', 'noRobots', 'noSitemap']) assert.ok(dx.codes.includes(code), code);
  for (const code of ['mobileFail', 'jsErrors', 'noTitle', 'overflow']) assert.ok(!dx.codes.includes(code), code);
  assert.deepStrictEqual(result.brokenLinks, [{ link: `${base}gone`, status: 404 }]);
  assert.strictEqual(result.linksChecked, 2);
  for (const s of [secret, pub, site]) { s.close(); s.closeAllConnections(); }
  console.log('BROWSER TESTS PASSED');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
