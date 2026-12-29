// The only door from the browser to the internet: a small SOCKS5 server on 127.0.0.1.
// page.route() sees just the first URL of a redirect chain and misses service workers and WebSockets, and Chromium
// resolves names again by itself. Here one lookup serves both the check and the connection, for everything the
// browser opens. If the gate cannot start, the browser does not start either.
const net = require('node:net');
const { assertPublicHost, guardedLookup } = require('./netguard');

const CONNECT_MS = 6000;

function dial(address, port) {
  return new Promise((ok, no) => {
    const s = net.connect({ host: address, port });
    const stop = (e) => { clearTimeout(timer); s.destroy(); no(e); };
    const timer = setTimeout(() => stop(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), CONNECT_MS);
    s.once('error', stop);
    s.once('connect', () => { clearTimeout(timer); s.off('error', stop); ok(s); });
  });
}

async function open(host, port) {
  await assertPublicHost(`http://${net.isIPv6(host) ? `[${host}]` : host}/`);
  const list = await new Promise((ok, no) => { guardedLookup(host, { all: true }, (e, l) => (e ? no(e) : ok(l))); });
  let last;
  // IPv4 first: many runners have no IPv6 route out.
  for (const a of [...list].sort((x, y) => x.family - y.family).slice(0, 4)) {
    try { return await dial(a.address, port); } catch (e) { last = e; }
  }
  throw last;
}

// SOCKS5 reply codes: 2 not allowed, 4 host unreachable, 5 refused.
const codeOf = (e) => ({ PRIVATE_HOST: 2, ECONNREFUSED: 5 })[e && e.code] || 4;
const reply = (code) => Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0]);

function serve(client) {
  let buf = Buffer.alloc(0);
  let greeted = false;
  client.on('error', () => client.destroy());
  client.setTimeout(120e3, () => client.destroy());
  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > 1024) return client.destroy();
    if (!greeted) {
      if (buf.length < 2 || buf.length < 2 + buf[1]) return undefined;
      if (buf[0] !== 5) return client.destroy();
      buf = buf.subarray(2 + buf[1]);
      greeted = true;
      client.write(Buffer.from([5, 0]));
    }
    if (buf.length < 5) return undefined;
    if (buf[0] !== 5 || buf[1] !== 1) return client.end(reply(7)); // only CONNECT
    const type = buf[3];
    const size = type === 1 ? 4 : type === 4 ? 16 : type === 3 ? 1 + buf[4] : 0;
    if (!size) return client.end(reply(8));
    if (buf.length < 4 + size + 2) return undefined;
    const raw = buf.subarray(4, 4 + size);
    const host = type === 1 ? [...raw].join('.') : type === 3 ? raw.subarray(1).toString('latin1').toLowerCase()
      : raw.toString('hex').match(/.{4}/g).join(':');
    const port = buf.readUInt16BE(4 + size);
    const rest = buf.subarray(4 + size + 2);
    client.off('data', onData);
    client.pause();
    open(host, port).then((up) => {
      if (client.destroyed) return up.destroy();
      up.on('error', () => client.destroy());
      up.on('close', () => client.destroy());
      client.on('close', () => up.destroy());
      client.write(reply(0));
      if (rest.length) up.write(rest);
      client.pipe(up);
      return up.pipe(client);
    }, (e) => { if (!client.destroyed) client.end(reply(codeOf(e))); });
    return undefined;
  };
  client.on('data', onData);
}

let starting = null;
function gateUrl() {
  if (!starting) {
    starting = new Promise((ok, no) => {
      const server = net.createServer(serve);
      server.once('error', (e) => { starting = null; no(e); });
      server.listen(0, '127.0.0.1', () => { server.unref(); ok(`socks5://127.0.0.1:${server.address().port}`); });
    });
  }
  return starting;
}

// "<-loopback>": by default Chromium goes to localhost past the proxy. WebRTC must not leave over UDP either.
async function gated(options = {}) {
  return {
    ...options,
    proxy: { server: await gateUrl(), bypass: '<-loopback>' },
    args: [...(options.args || []), '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'],
  };
}

module.exports = { gated, gateUrl, open };
