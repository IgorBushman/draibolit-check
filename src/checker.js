// Express site "checkup": loads a page in desktop and mobile Chromium and collects symptoms.
const { t } = require('./i18n');
const { scanLeaks, MAX_SCRIPT_BYTES, MAX_TOTAL_BYTES } = require('./leaks');
const { normalizeUrl, isPrivateIp, assertPublicHost, safeFetch, cancelBody } = require('./netguard');

const NAV_TIMEOUT = Number(process.env.NAV_TIMEOUT_MS || 30000);
const MAX_LINKS = Number(process.env.MAX_LINKS || 25);
const MAX_COLLECTED_SCRIPTS = 80;

const withoutHash = (href) => href.replace(/#.*$/, '');

async function withDeadline(ms, job) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try { return await job(ctrl.signal); } finally { clearTimeout(timer); }
}

async function checkLinks(input) {
  const links = [...new Set(input.map(withoutHash))];
  const results = [];
  let i = 0;
  async function worker() {
    while (i < links.length) {
      const link = links[i++];
      try {
        const status = await withDeadline(8000, async (signal) => {
          let res = await safeFetch(link, { method: 'HEAD', signal });
          await cancelBody(res);
          // Many servers answer HEAD wrongly: only what GET also refuses is broken.
          if (res.status >= 400) {
            res = await safeFetch(link, { method: 'GET', signal });
            await cancelBody(res);
          }
          return res.status;
        });
        // 401/403/429 usually mean bot protection (Cloudflare, Upwork…), not a dead page: don't flag them.
        if (status >= 400 && ![401, 403, 429].includes(status)) results.push({ link, status });
      } catch (e) {
        // A public page linking to localhost or an internal address is broken for every visitor.
        results.push({ link, status: e && e.code === 'PRIVATE_HOST' ? 'private address' : 'no response' });
      }
    }
  }
  await Promise.all(Array.from({ length: 5 }, worker));
  return results;
}

// robots.txt and sitemap.xml. Single-page apps answer "200 text/html" to any address: the file is still missing.
async function checkTextAssetMissing(url) {
  try {
    return await withDeadline(8000, async (signal) => {
      const res = await safeFetch(url, { method: 'GET', signal });
      await cancelBody(res);
      if ([401, 403, 429].includes(res.status)) return false;
      return res.status >= 400 || /text\/html/i.test(res.headers.get('content-type') || '');
    });
  } catch {
    return true;
  }
}

// Stops requests to non-public addresses early and by name. The gate (src/gate.js) is what redirects cannot get past.
function requestFilter() {
  const verdicts = new Map(); // hostname -> Promise<boolean>, for one run
  const allowed = (href) => {
    let u;
    try { u = new URL(href); } catch { return Promise.resolve(false); }
    if (!['http:', 'https:'].includes(u.protocol)) return Promise.resolve(false);
    if (!verdicts.has(u.hostname)) verdicts.set(u.hostname, assertPublicHost(u).then(() => true, (e) => e.code !== 'PRIVATE_HOST')); // a DNS error is reported by the browser itself
    return verdicts.get(u.hostname);
  };
  return async (route) => {
    const href = route.request().url();
    if (/^(data|blob|about):/i.test(href) || await allowed(href)) return route.continue();
    return route.abort('blockedbyclient');
  };
}

async function inspect(browser, url, mobile, { collectScripts = false, filter = requestFilter() } = {}) {
  const context = await browser.newContext(mobile
    ? { viewport: { width: 375, height: 812 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2,
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1 DrAIbolitBot' }
    : { viewport: { width: 1366, height: 800 },
        userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 DrAIbolitBot' });
  const page = await context.newPage();
  await page.route('**/*', filter);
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
  let collected = 0;
  if (collectScripts) {
    page.on('response', (r) => {
      if (r.request().resourceType() !== 'script' || r.status() >= 400) return;
      if (scriptJobs.length >= MAX_COLLECTED_SCRIPTS || Number(r.headers()['content-length'] || 0) > MAX_SCRIPT_BYTES) return;
      scriptJobs.push((async () => {
        if (collected >= MAX_TOTAL_BYTES) return null;
        const text = await r.text();
        if (text.length > MAX_SCRIPT_BYTES || collected + text.length > MAX_TOTAL_BYTES) return null;
        collected += text.length;
        return { url: r.url(), text };
      })().catch(() => null));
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
  // Loaded here, not at the top: unit tests run without a browser installed.
  const { chromium } = require('playwright');
  const { gated } = require('./gate');
  const browser = await chromium.launch(await gated({
    executablePath: executablePath || process.env.CHROMIUM_PATH || undefined,
    // GitHub runners often cannot start Chromium's own sandbox. Set CHROMIUM_SANDBOX=1 where it works.
    chromiumSandbox: process.env.CHROMIUM_SANDBOX === '1',
    args: [...(process.env.CHROMIUM_SANDBOX === '1' ? [] : ['--no-sandbox']), '--disable-dev-shm-usage'],
  }));
  try {
    const filter = requestFilter();
    const desktop = await inspect(browser, url, false, { collectScripts: true, filter });
    if (desktop.error) return { url, error: desktop.error };
    const mobile = await inspect(browser, url, true, { filter });
    const origin = new URL(desktop.finalUrl).origin;
    const toCheck = [...new Set(desktop.links.map(withoutHash))]
      .filter((l) => !/^https?:\/\/[^/]*(facebook|instagram|linkedin|twitter|x\.com|t\.me|wa\.me)/i.test(l))
      .sort((a, b) => (b.startsWith(origin) ? 1 : 0) - (a.startsWith(origin) ? 1 : 0))
      .slice(0, MAX_LINKS);
    const brokenLinks = await checkLinks(toCheck);
    // Browsers request /favicon.ico silently, so check it directly when the page declares no icon.
    let noFavicon = false;
    if (!desktop.iconLink) noFavicon = (await checkLinks([origin + '/favicon.ico'])).length > 0;
    const [robotsMissing, sitemapMissing] = await Promise.all([
      checkTextAssetMissing(origin + '/robots.txt'),
      checkTextAssetMissing(origin + '/sitemap.xml'),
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
  const m = r.mobile && !r.mobile.error ? r.mobile : null;
  const sec = (ms) => (ms / 1000).toFixed(1);
  const codes = []; // finding codes, used by the deep report to attach fixes
  const items = []; // { level, code, text } in the order found
  const add = (list, code, text) => { list.push(text); codes.push(code); items.push({ level: list === crit ? 'crit' : 'warn', code, text }); };

  if (d.status && d.status >= 400) add(crit, 'httpError', f.httpError(d.status));
  if (!d.finalUrl.startsWith('https://')) add(crit, 'noHttps', f.noHttps);
  else ok.push(f.https);
  const mixed = new Set([...d.mixed, ...(m && m.mixed ? m.mixed : [])]);
  if (mixed.size) add(warn, 'mixed', f.mixed(mixed.size));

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

module.exports = { runCheck, diagnose, checkLinks, checkTextAssetMissing, requestFilter, normalizeUrl, isPrivateIp };
