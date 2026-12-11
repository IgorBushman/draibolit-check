// Express site "checkup": loads a page in desktop and mobile Chromium and collects symptoms.
const { chromium } = require('playwright');
const dns = require('node:dns').promises;
const net = require('node:net');
const { t } = require('./i18n');
const { scanLeaks } = require('./leaks');

const NAV_TIMEOUT = Number(process.env.NAV_TIMEOUT_MS || 30000);
const MAX_LINKS = Number(process.env.MAX_LINKS || 25);

function normalizeUrl(input) {
  let s = String(input || '').trim();
  const m = s.match(/(https?:\/\/[^\s]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?)/i);
  if (!m) return null;
  s = m[1];
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    return u;
  } catch {
    return null;
  }
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') ||
    v.startsWith('fe80') || v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') ||
    v.startsWith('::ffff:192.168.');
}

// Blocks checks of internal addresses (SSRF protection) unless explicitly allowed for local tests.
async function assertPublicHost(url) {
  if (process.env.ALLOW_PRIVATE_HOSTS === '1') return;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('PRIVATE_HOST');
  }
  const addrs = net.isIP(host) ? [{ address: host }] : await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) throw new Error('PRIVATE_HOST');
}

async function checkLinks(links) {
  const results = [];
  let i = 0;
  async function worker() {
    while (i < links.length) {
      const link = links[i++];
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 8000);
      try {
        let res = await fetch(link, { method: 'HEAD', redirect: 'follow', signal: ctrl.signal });
        if (res.status === 405 || res.status === 403 || res.status === 501) {
          res = await fetch(link, { method: 'GET', redirect: 'follow', signal: ctrl.signal });
        }
        // 401/403/429 usually mean bot protection (Cloudflare, Upwork…), not a dead page: don't flag them.
        if (res.status >= 400 && ![401, 403, 429].includes(res.status)) results.push({ link, status: res.status });
      } catch {
        results.push({ link, status: 'no response' });
      } finally {
        clearTimeout(t);
      }
    }
  }
  await Promise.all(Array.from({ length: 5 }, worker));
  return results;
}

async function inspect(browser, url, mobile, { collectScripts = false } = {}) {
  const context = await browser.newContext(mobile
    ? { viewport: { width: 375, height: 812 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2,
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1 DrAIbolitBot' }
    : { viewport: { width: 1366, height: 800 },
        userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 DrAIbolitBot' });
  const page = await context.newPage();
  const consoleErrors = [];
  const failedRequests = [];
  const mixed = new Set();
  // "Failed to load resource" duplicates failed requests (tracked separately), so it is not a JS error.
  page.on('console', (m) => {
    if (m.type() === 'error' && !/^Failed to load resource/i.test(m.text())) consoleErrors.push(m.text().slice(0, 200));
  });
  page.on('pageerror', (e) => consoleErrors.push(String(e.message || e).slice(0, 200)));
  page.on('requestfailed', (r) => failedRequests.push({ url: r.url(), status: r.failure()?.errorText || 'failed' }));
  page.on('response', (r) => { if (r.status() >= 400) failedRequests.push({ url: r.url(), status: r.status() }); });
  page.on('request', (r) => {
    if (url.protocol === 'https:' && r.url().startsWith('http://')) mixed.add(r.url());
  });
  const resources = [];
  // Script bodies for the passive leak scan (desktop pass only).
  const scriptJobs = [];
  if (collectScripts) {
    page.on('response', (r) => {
      if (r.request().resourceType() !== 'script' || r.status() >= 400) return;
      scriptJobs.push(r.text().then((text) => ({ url: r.url(), text })).catch(() => null));
    });
  }
  page.on('requestfinished', async (r) => {
    try {
      const sizes = await r.sizes();
      resources.push({ url: r.url(), type: r.resourceType(), bytes: sizes.responseBodySize || 0 });
    } catch { /* request may be gone */ }
  });

  const started = Date.now();
  let response;
  try {
    response = await page.goto(url.href, { waitUntil: 'load', timeout: NAV_TIMEOUT });
  } catch (e) {
    await context.close();
    return { error: /timeout/i.test(e.message) ? 'TIMEOUT' : 'UNREACHABLE', detail: e.message };
  }
  const loadMs = Date.now() - started;
  await page.waitForTimeout(1500);

  const data = await page.evaluate(() => {
    const vw = window.innerWidth;
    const overflow = document.documentElement.scrollWidth > vw + 2;
    const meta = (n) => document.querySelector(`meta[name="${n}"]`)?.getAttribute('content') || '';
    const imgs = [...document.images];
    const links = [...document.querySelectorAll('a[href]')]
      .map((a) => a.href)
      .filter((h) => /^https?:/i.test(h));
    const nav = performance.getEntriesByType('navigation')[0];
    const lcpEntries = performance.getEntriesByType('largest-contentful-paint');
    return {
      title: document.title.trim(),
      description: meta('description').trim(),
      viewportMeta: !!document.querySelector('meta[name="viewport"]'),
      iconLink: !!document.querySelector('link[rel~="icon"]'),
      ogTitle: !!document.querySelector('meta[property="og:title"]'),
      ogImage: !!document.querySelector('meta[property="og:image"]'),
      unlabeledInputs: [...document.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=button]), textarea, select')]
        .filter((el) => !(el.labels && el.labels.length) && !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby') && !el.getAttribute('title')).length,
      unnamedButtons: [...document.querySelectorAll('button, [role=button]')]
        .filter((b) => !(b.innerText || '').trim() && !b.getAttribute('aria-label') && !b.getAttribute('title') && !b.querySelector('img[alt]:not([alt=""])')).length,
      h1: document.querySelectorAll('h1').length,
      imgNoAlt: imgs.filter((i) => !i.hasAttribute('alt')).length,
      imgTotal: imgs.length,
      lang: document.documentElement.getAttribute('lang') || '',
      overflow,
      scrollWidth: document.documentElement.scrollWidth,
      vw,
      links: [...new Set(links)],
      domContentLoaded: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
      lcp: lcpEntries.length ? Math.round(lcpEntries[lcpEntries.length - 1].startTime) : null,
    };
  });
  await page.waitForTimeout(300);
  const headers = response ? await response.allHeaders() : {};
  let scripts;
  if (collectScripts) {
    const inline = await page.evaluate(() => [...document.scripts].filter((x) => !x.src).map((x) => x.textContent || '')).catch(() => []);
    scripts = [...(await Promise.all(scriptJobs)).filter(Boolean), ...inline.map((text, i) => ({ url: `inline#${i}`, text }))];
  }
  await context.close();
  return {
    scripts,
    headers,
    resources,
    status: response ? response.status() : null,
    finalUrl: response ? response.url() : url.href,
    loadMs, consoleErrors: [...new Set(consoleErrors)], failedRequests, mixed: [...mixed], ...data,
  };
}

async function runCheck(input, { executablePath } = {}) {
  const url = normalizeUrl(input);
  if (!url) throw new Error('BAD_URL');
  await assertPublicHost(url);
  const browser = await chromium.launch({
    executablePath: executablePath || process.env.CHROMIUM_PATH || undefined,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const desktop = await inspect(browser, url, false, { collectScripts: true });
    if (desktop.error) return { url, error: desktop.error };
    const mobile = await inspect(browser, url, true);
    const origin = new URL(desktop.finalUrl).origin;
    const toCheck = desktop.links
      .filter((l) => !/^https?:\/\/[^/]*(facebook|instagram|linkedin|twitter|x\.com|t\.me|wa\.me)/i.test(l))
      .sort((a, b) => (b.startsWith(origin) ? 1 : 0) - (a.startsWith(origin) ? 1 : 0))
      .slice(0, MAX_LINKS);
    const brokenLinks = await checkLinks(toCheck);
    // Browsers request /favicon.ico silently, so check it directly when the page declares no icon.
    let noFavicon = false;
    if (!desktop.iconLink) noFavicon = (await checkLinks([origin + '/favicon.ico'])).length > 0;
    const [robotsMissing, sitemapMissing] = await Promise.all([
      checkLinks([origin + '/robots.txt']).then((x) => x.length > 0),
      checkLinks([origin + '/sitemap.xml']).then((x) => x.length > 0),
    ]);
    const leaks = await scanLeaks(desktop.scripts || []).catch(() => ({ findings: [], exposedMaps: [], supabase: { urls: [], anonKeys: [], tables: [] } }));
    delete desktop.scripts; // don't keep megabytes of JS around
    return { url, desktop, mobile, brokenLinks, linksChecked: toCheck.length, noFavicon, robotsMissing, sitemapMissing, leaks };
  } finally {
    await browser.close();
  }
}

// Turns raw data into findings and a 0–100 health score, in the user's language.
function diagnose(r, lang = 'ru') {
  const f = t(lang).f;
  const crit = [];
  const warn = [];
  const ok = [];
  const d = r.desktop;
  const m = r.mobile.error ? null : r.mobile;
  const sec = (ms) => (ms / 1000).toFixed(1);
  const codes = []; // finding codes, used by the deep report to attach fixes
  const items = []; // { level, code, text } in the order found
  const add = (list, code, text) => { list.push(text); codes.push(code); items.push({ level: list === crit ? 'crit' : 'warn', code, text }); };

  if (d.status && d.status >= 400) add(crit, 'httpError', f.httpError(d.status));
  if (!d.finalUrl.startsWith('https://')) add(crit, 'noHttps', f.noHttps);
  else ok.push(f.https);
  if (d.mixed.length) add(warn, 'mixed', f.mixed(d.mixed.length));

  const errs = [...new Set([...d.consoleErrors, ...(m ? m.consoleErrors : [])])];
  if (errs.length) add(crit, 'jsErrors', f.jsErrors(errs.length));
  else ok.push(f.consoleOk);

  const failed = [...new Map([...d.failedRequests, ...(m ? m.failedRequests : [])].map((x) => [x.url, x])).values()]
    .filter((x) => !/\/favicon\.ico(\?|$)/i.test(x.url));
  if (failed.length) add(warn, 'failed', f.failed(failed.length));
  if (r.noFavicon) add(warn, 'favicon', f.favicon);

  if (r.brokenLinks.length) add(crit, 'broken', f.broken(r.brokenLinks.length, r.linksChecked));
  else if (r.linksChecked) ok.push(f.linksOk(r.linksChecked));

  const loadS = d.loadMs / 1000;
  if (loadS > 6) add(crit, 'slow', f.slow(sec(d.loadMs)));
  else if (loadS > 3) add(warn, 'medium', f.medium(sec(d.loadMs)));
  else ok.push(f.fast(sec(d.loadMs)));

  if (m) {
    if (!m.viewportMeta) add(crit, 'noViewport', f.noViewport);
    if (m.overflow) add(crit, 'overflow', f.overflow(m.scrollWidth, m.vw));
    else if (m.viewportMeta) ok.push(f.mobileOk);
    if (m.loadMs / 1000 > 6) add(warn, 'mobileSlow', f.mobileSlow(sec(m.loadMs)));
  } else {
    add(warn, 'mobileFail', f.mobileFail);
  }

  if (!d.title) add(crit, 'noTitle', f.noTitle);
  else ok.push(f.titleOk);
  if (!d.description) add(warn, 'noDesc', f.noDesc);
  if (d.h1 === 0) add(warn, 'noH1', f.noH1);
  else if (d.h1 > 1) add(warn, 'manyH1', f.manyH1(d.h1));
  if (d.imgNoAlt) add(warn, 'noAlt', f.noAlt(d.imgNoAlt, d.imgTotal));
  if (!d.ogTitle || !d.ogImage) add(warn, 'noOg', f.noOg);
  if (r.robotsMissing) add(warn, 'noRobots', f.noRobots);
  if (r.sitemapMissing) add(warn, 'noSitemap', f.noSitemap);
  if (!d.lang) add(warn, 'noLang', f.noLang);
  if (d.unlabeledInputs) add(warn, 'unlabeled', f.unlabeled(d.unlabeledInputs));
  if (d.unnamedButtons) add(warn, 'unnamedBtn', f.unnamedBtn(d.unnamedButtons));

  const res = d.resources || [];
  const heavyImgs = res.filter((x) => x.type === 'image' && x.bytes > 300 * 1024);
  const totalKb = Math.round(res.reduce((a, x) => a + x.bytes, 0) / 1024);
  if (heavyImgs.length) add(warn, 'heavyImg', f.heavyImg(heavyImgs.length));
  if (totalKb > 4096) add(crit, 'weightCrit', f.weightCrit((totalKb / 1024).toFixed(1)));
  else if (totalKb > 2560) add(warn, 'weightWarn', f.weightWarn((totalKb / 1024).toFixed(1)));
  else if (totalKb > 0) ok.push(f.weightOk(totalKb));

  const h = d.headers || {};
  const missingSec = [];
  if (d.finalUrl.startsWith('https://') && !h['strict-transport-security']) missingSec.push('HSTS');
  if (!h['content-security-policy']) missingSec.push('CSP');
  if (!h['x-frame-options'] && !/frame-ancestors/i.test(h['content-security-policy'] || '')) missingSec.push(f.xfo);
  if (!h['x-content-type-options']) missingSec.push('X-Content-Type-Options');
  if (missingSec.length >= 3) add(warn, 'secNone', f.secNone(missingSec.join(', ')));
  else if (missingSec.length) add(warn, 'secSome', f.secSome(missingSec.join(', ')));
  else ok.push(f.secOk);

  // Leaks found in the JavaScript the page ships to every visitor.
  const lk = r.leaks || { findings: [], exposedMaps: [], supabase: { urls: [] } };
  const critLeaks = lk.findings.filter((x) => x.level === 'crit');
  if (critLeaks.length) add(crit, 'leakSecret', f.leakSecret(critLeaks.length, [...new Set(critLeaks.map((x) => f.leakKind[x.kind] || x.kind))].join(', ')));
  if (lk.findings.some((x) => x.kind === 'stripeTest')) add(warn, 'leakTestKey', f.leakTestKey);
  if (lk.findings.some((x) => x.kind === 'googleKey')) add(warn, 'leakGoogleKey', f.leakGoogleKey);
  if (lk.exposedMaps.length) add(warn, 'sourceMaps', f.sourceMaps(lk.exposedMaps.length));
  if (!lk.findings.length && !lk.exposedMaps.length && r.leaks) ok.push(f.leaksOk);
  if (lk.supabase.urls.length) ok.push(f.supabaseFound);

  const score = Math.max(5, Math.min(100, 100 - crit.length * 15 - warn.length * 4));
  return { crit, warn, ok, codes, items, score, errorsSample: errs.slice(0, 3), brokenSample: r.brokenLinks.slice(0, 3), leaks: lk.findings.map((x) => ({ kind: x.kind, level: x.level, masked: x.masked })) };
}

module.exports = { runCheck, diagnose, normalizeUrl, isPrivateIp };
