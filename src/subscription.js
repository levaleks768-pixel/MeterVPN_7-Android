const PRIV = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16'];

function stream(o) {
  const s = { network: o.net === 'raw' ? 'tcp' : o.net, security: o.sec || 'none' };
  if (o.net === 'ws') s.wsSettings = { path: o.path || '/', headers: o.host ? { Host: o.host } : undefined };
  else if (o.net === 'grpc') s.grpcSettings = { serviceName: o.service || o.path || '' };
  else if (o.net === 'httpupgrade') s.httpupgradeSettings = { path: o.path || '/', host: o.host || '' };
  else if (o.net === 'xhttp' || o.net === 'splithttp') { s.network = 'xhttp'; s.xhttpSettings = { path: o.path || '/', host: o.host || '', mode: o.mode || 'auto' }; }
  else if (o.net === 'tcp' && o.type === 'http') s.tcpSettings = { header: { type: 'http', request: { path: [o.path || '/'], headers: { Host: [o.host || ''] } } } };
  if (s.security === 'tls') s.tlsSettings = { serverName: o.sni || o.host || undefined, fingerprint: o.fp || 'chrome', alpn: o.alpn ? o.alpn.split(',') : undefined };
  if (s.security === 'reality') s.realitySettings = { serverName: o.sni, fingerprint: o.fp || 'chrome', publicKey: o.pbk, shortId: o.sid || '', spiderX: o.spx || '' };
  return s;
}
function b64(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
  while (s.length % 4) s += '=';
  if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').toString('utf8');
  const bin = atob(s), bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}
function hostPort(s) {
  const i = s.lastIndexOf(':');
  return [s.slice(0, i).replace(/^\[|\]$/g, ''), +s.slice(i + 1)];
}

function parseLink(l) {
  const proto = l.slice(0, l.indexOf(':'));
  if (proto === 'vmess') {
    const j = JSON.parse(b64(l.slice(8)));
    return { proto, name: j.ps || 'vmess', host: j.add, port: +j.port, out: { protocol: 'vmess',
      settings: { vnext: [{ address: j.add, port: +j.port, users: [{ id: j.id, alterId: +(j.aid || 0), security: j.scy || 'auto' }] }] },
      streamSettings: stream({ net: j.net || 'tcp', sec: j.tls === 'tls' ? 'tls' : 'none', sni: j.sni, host: j.host, path: j.path, alpn: j.alpn, fp: j.fp, type: j.type }) } };
  }
  if (proto === 'ss') {
    const name = decodeURIComponent((l.split('#')[1] || '').trim()) || 'shadowsocks';
    let body = l.slice(5).split('#')[0].split('?')[0];
    if (!body.includes('@')) body = b64(body);
    const at = body.lastIndexOf('@');
    let cred = decodeURIComponent(body.slice(0, at));
    if (!cred.includes(':')) cred = b64(cred);
    const [host, port] = hostPort(body.slice(at + 1));
    const c = cred.indexOf(':');
    return { proto, name, host, port, out: { protocol: 'shadowsocks', settings: { servers: [{ address: host, port, method: cred.slice(0, c), password: cred.slice(c + 1) }] } } };
  }
  if (proto === 'vless' || proto === 'trojan') {
    const u = new URL(l);
    const q = (k) => u.searchParams.get(k) || '';
    const host = u.hostname.replace(/^\[|\]$/g, ''), port = +u.port;
    const name = decodeURIComponent(u.hash.slice(1)) || proto;
    const st = stream({ net: q('type') || 'tcp', sec: q('security') || (proto === 'trojan' ? 'tls' : 'none'), sni: q('sni') || q('peer'),
      fp: q('fp'), alpn: q('alpn'), pbk: q('pbk'), sid: q('sid'), spx: q('spx'), path: q('path'), host: q('host'),
      service: q('serviceName'), mode: q('mode'), type: q('headerType') });
    const id = decodeURIComponent(u.username);
    const out = proto === 'vless'
      ? { protocol: 'vless', settings: { vnext: [{ address: host, port, users: [{ id, encryption: q('encryption') || 'none', flow: q('flow') || undefined }] }] }, streamSettings: st }
      : { protocol: 'trojan', settings: { servers: [{ address: host, port, password: id }] }, streamSettings: st };
    return { proto, name, host, port, out };
  }
  if (proto === 'socks' || proto === 'socks5') {
    const u = new URL(l.replace(/^socks:/i, 'socks5:'));
    const host = u.hostname.replace(/^\[|\]$/g, ''), port = +u.port || 1080;
    const name = decodeURIComponent(u.hash.slice(1)) || 'socks';
    let user = decodeURIComponent(u.username), pass = decodeURIComponent(u.password);
    if (user && !pass) { try { const d = b64(user); if (d.includes(':')) { pass = d.slice(d.indexOf(':') + 1); user = d.slice(0, d.indexOf(':')); } } catch {} }
    const srv = { address: host, port };
    if (user) srv.users = [{ user, pass }];
    return { proto: 'socks', name, host, port, out: { protocol: 'socks', settings: { servers: [srv] } } };
  }
  return null; // hysteria2 и др. пока не поддерживаются
}

function parseText(text) {
  let t = String(text).trim();
  if (t[0] === '[' || t[0] === '{') {
    let j; try { j = JSON.parse(t); } catch { return []; }
    return (Array.isArray(j) ? j : [j]).filter((x) => x && Array.isArray(x.outbounds)).map((x, i) => {
      const ob = x.outbounds.find((o) => o.settings && (o.settings.vnext || o.settings.servers)) || x.outbounds[0] || {};
      const s = (ob.settings && (ob.settings.vnext || ob.settings.servers) || [{}])[0];
      return { proto: ob.protocol || 'xray', name: x.remarks || x.name || 'Сервер ' + (i + 1), host: s.address, port: s.port, full: x };
    });
  }
  if (!/:\/\//.test(t)) { try { t = b64(t.replace(/\s/g, '')); } catch {} }
  const out = [];
  for (const line of t.split(/\r?\n/)) {
    const l = line.trim();
    if (!/^(vless|vmess|trojan|ss|socks5?):\/\//.test(l)) continue;
    try { const n = parseLink(l); if (n && n.host && n.port) out.push(n); } catch {}
  }
  return out;
}

// Загрузка подписки. http({url, headers, timeout}) → { status, headers: {имя в нижнем регистре: значение}, body }
async function fetchSub(url, hwid, env) {
  env = env || {};
  if (typeof env.http !== 'function') throw new Error('Не задан HTTP-транспорт');
  let r;
  try {
    r = await env.http({ url, timeout: 15000, headers: {
      'User-Agent': 'MeterVPN/0.8 (' + (env.os || 'Android') + ')', 'x-hwid': hwid,
      'x-device-os': env.os || 'Android', 'x-ver-os': env.release || '', 'x-device-model': env.model || 'Android' } });
  } catch (e) {
    throw new Error(/timeout|timed out/i.test(String(e && e.message)) ? 'Сервер подписки не ответил за 15 секунд' : 'Не удалось подключиться к серверу подписки');
  }
  if (r.status === 401 || r.status === 403) throw new Error('Подписка отклонена (' + r.status + '). Возможно, превышен лимит устройств');
  if (r.status === 404) throw new Error('Подписка не найдена. Проверьте ссылку');
  if (r.status < 200 || r.status >= 300) throw new Error('Сервер подписки ответил ошибкой ' + r.status);
  const text = String(r.body || '');
  if (text.length > 5e6) throw new Error('Слишком большой ответ подписки');
  const nodes = parseText(text);
  if (!nodes.length) throw new Error('В подписке нет поддерживаемых серверов (vless, vmess, trojan, ss, socks)');
  const h = r.headers || {};
  let title = h['profile-title'] || '';
  if (title.startsWith('base64:')) { try { title = b64(title.slice(7)); } catch { title = ''; } }
  return { nodes, title, info: h['subscription-userinfo'] || '' };
}

const DNS = { cloudflare: 'https://1.1.1.1/dns-query', google: 'https://8.8.8.8/dns-query', quad9: 'https://9.9.9.9/dns-query' };

function withStats(c, o) {
  if (!o.statsPort) return c;
  c.stats = {};
  c.api = { tag: 'api', services: ['StatsService'] };
  c.policy = { ...(c.policy || {}), system: { ...((c.policy || {}).system || {}), statsOutboundUplink: true, statsOutboundDownlink: true } };
  c.inbounds = [...c.inbounds, { tag: 'api', listen: '127.0.0.1', port: o.statsPort, protocol: 'dokodemo-door', settings: { address: '127.0.0.1' } }];
  c.routing = c.routing || {};
  c.routing.rules = [{ type: 'field', inboundTag: ['api'], outboundTag: 'api' }, ...(c.routing.rules || [])];
  return c;
}

// Записи с адресом сервера: vnext / servers (классический вид) или плоский settings.address (новый вид vless)
function entries(ob) {
  const st = (ob && ob.settings) || {};
  return st.vnext || st.servers || (st.address ? [st] : []);
}
function serverHosts(node) {
  const set = new Set();
  const obs = node.full ? node.full.outbounds || [] : [node.out];
  for (const ob of obs) for (const e of entries(ob)) if (e && e.address) set.add(String(e.address));
  if (!node.full && node.host) set.add(String(node.host));
  return [...set];
}
// Подставляет в outbound готовый IP вместо домена и сохраняет SNI / Host, чтобы соединение с сервером не зависело от DNS внутри туннеля
function pin(ob, pins) {
  const ss = ob.streamSettings;
  for (const e of entries(ob)) {
    const dom = e && e.address, ip = pins[dom];
    if (!ip) continue;
    e.address = ip;
    if (!ss) continue;
    if (ss.security === 'tls') { ss.tlsSettings = ss.tlsSettings || {}; ss.tlsSettings.serverName = ss.tlsSettings.serverName || dom; }
    if (ss.wsSettings) { ss.wsSettings.headers = ss.wsSettings.headers || {}; if (!ss.wsSettings.headers.Host && !ss.wsSettings.host) ss.wsSettings.headers.Host = dom; }
    if (ss.httpupgradeSettings && !ss.httpupgradeSettings.host) ss.httpupgradeSettings.host = dom;
    if (ss.xhttpSettings && !ss.xhttpSettings.host) ss.xhttpSettings.host = dom;
    if (ss.grpcSettings && !ss.grpcSettings.authority) ss.grpcSettings.authority = dom;
  }
}

function buildConfig(node, port, o = {}) {
  const inbound = { tag: 'in', listen: '127.0.0.1', port, protocol: 'http', sniffing: { enabled: o.sniffing !== false, destOverride: ['http', 'tls'] } };
  const inbounds = [inbound];
  // TUN: весь трафик системы заходит в ядро через виртуальный адаптер; http-вход остаётся для статистики, пинга и проверки IP
  if (o.tun) inbounds.push({ tag: 'tun', protocol: 'tun', settings: { name: o.tunName || 'MeterTun', MTU: 1500 }, sniffing: { enabled: true, destOverride: ['http', 'tls'] } });
  // Android: tun2socks читает VPN-интерфейс и передаёт трафик в локальный SOCKS-вход ядра (с UDP)
  if (o.socksPort) inbounds.push({ tag: 'tun', listen: '127.0.0.1', port: o.socksPort, protocol: 'socks', settings: { auth: 'noauth', udp: true, ip: '127.0.0.1' }, sniffing: { enabled: true, destOverride: ['http', 'tls'] } });
  const log = { loglevel: 'warning' };
  const direct = { tag: 'direct', protocol: 'freedom' };
  let c;
  if (node.full) {
    c = JSON.parse(JSON.stringify(node.full));
    c.inbounds = inbounds; c.log = log;
    if (!c.outbounds.some((o2) => o2.tag === 'direct')) c.outbounds.push(direct);
  } else {
    c = { log, inbounds, outbounds: [JSON.parse(JSON.stringify({ ...node.out, tag: 'proxy' })), direct],
      routing: { domainStrategy: 'AsIs', rules: o.bypassLan === false ? [] : [{ type: 'field', ip: PRIV, outboundTag: 'direct' }] } };
  }
  if (o.pins) for (const ob of c.outbounds) pin(ob, o.pins);
  if (o.tun || o.socksPort) {
    // DNS-запросы приложений перехватываются и решаются самим ядром через DoH внутри туннеля, поэтому утечки DNS нет
    if (!c.outbounds.some((x) => x.tag === 'dns-out')) c.outbounds.push({ tag: 'dns-out', protocol: 'dns' });
    c.routing = c.routing || {};
    c.routing.rules = [{ type: 'field', inboundTag: ['tun'], network: 'udp', port: '53', outboundTag: 'dns-out' }, ...(c.routing.rules || [])];
    if (!c.dns) c.dns = { servers: [DNS[o.dns] || DNS.cloudflare], queryStrategy: 'UseIPv4' };
  } else if (DNS[o.dns] && !c.dns) c.dns = { servers: [DNS[o.dns]] };
  return withStats(c, o);
}

function maskUrl(u) {
  try {
    const x = new URL(u); const p = x.pathname.split('/');
    const last = p.pop() || p.pop() || '';
    return x.origin + p.join('/') + '/' + last.slice(0, 3) + '••••••••';
  } catch { return '••••••••'; }
}

const API = { parseText, fetchSub, buildConfig, maskUrl, serverHosts, b64 };
if (typeof module !== 'undefined' && module.exports) module.exports = API;
else if (typeof window !== 'undefined') window.MVSub = API;
