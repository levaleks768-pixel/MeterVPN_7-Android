/* Слой связи интерфейса MeterVPN с Android.
 * Интерфейс (index.html) вызывает window.mv — тот же набор методов, что в версии для ПК (preload.js).
 * Здесь это работает через нативный плагин MeterVpn (VpnService + ядро Xray + tun2socks). */
(function () {
  'use strict';
  var cap = window.Capacitor || {};
  var MV = (cap.Plugins && cap.Plugins.MeterVpn) || (cap.registerPlugin && cap.registerPlugin('MeterVpn'));
  var Sub = window.MVSub;
  var noop = function () {};

  var DEF = { autoConnect: false, autoStart: false, systemProxy: true, port: 0, bypassLan: true, sniffing: true, updateHours: 12, pingOnLoad: true, sortPing: false, killSwitch: false, dns: 'system', tray: false, tun: false };
  var groups = [], nodes = [], timer = null;   // groups: подписки { id, url, title, info, updated, nodes }; nodes — все серверы подряд
  var cur = null;          // { index } — подключение, начатое из интерфейса
  var cbDrop = noop, cbSub = noop, cbDeep = noop, cbToggle = noop;
  var device = null;

  // ---------- хранилище ----------
  function load(key, def) { try { var v = localStorage.getItem(key); return v ? JSON.parse(v) : def; } catch (e) { return def; } }
  function save(key, val) { try { localStorage.setItem(key, JSON.stringify(val)); return true; } catch (e) { return false; } }
  function cfg() { return load('mv.cfg', {}); }
  function saveCfg(c) { save('mv.cfg', c); }
  function uuid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    var b = new Uint8Array(16); crypto.getRandomValues(b); b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
    var h = Array.prototype.map.call(b, function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }
  function hwid() { var c = cfg(); if (!c.hwid) { c.hwid = uuid(); saveCfg(c); } return c.hwid; }
  function settings() { var s = Object.assign({}, DEF, cfg().settings || {}); s.tun = false; s.systemProxy = false; return s; }
  function saveSettings(p) {
    p = p || {}; var o = {};
    ['autoConnect', 'autoStart', 'bypassLan', 'sniffing', 'pingOnLoad', 'sortPing', 'killSwitch', 'tray'].forEach(function (k) { if (typeof p[k] === 'boolean') o[k] = p[k]; });
    if (['system', 'cloudflare', 'google', 'quad9'].indexOf(p.dns) >= 0) o.dns = p.dns;
    if ([0, 6, 12, 24, 72].indexOf(p.updateHours) >= 0) o.updateHours = p.updateHours;
    if (Number.isInteger(p.port) && (p.port === 0 || (p.port >= 1024 && p.port <= 65535))) o.port = p.port;
    var c = cfg(); c.settings = Object.assign({}, DEF, c.settings || {}, o); saveCfg(c);
    schedule();
    return settings();
  }
  function rid() { return uuid().slice(0, 8); }
  function rebuild() { nodes = []; groups.forEach(function (g) { g.nodes.forEach(function (n) { nodes.push(n); }); }); }
  function same(a, b) { return a && b && a.name === b.name && a.host === b.host && a.port === b.port; }
  // индекс подключённого сервера после изменения списка
  function remap(prev) { if (!cur || !prev) return; for (var i = 0; i < nodes.length; i++) if (same(nodes[i], prev)) { cur.index = i; return; } }
  function saveState() { save('mv.groups', groups); }
  function restore() {
    var j = load('mv.groups', null);
    if (Array.isArray(j)) groups = j.filter(function (g) { return g && Array.isArray(g.nodes) && g.nodes.length; });
    else {
      // переход со старой версии с одной подпиской
      var c = cfg(), old = load('mv.cache', null);
      if (old && Array.isArray(old.nodes) && old.nodes.length) {
        var m = old.meta || {};
        groups = [{ id: rid(), url: c.url || '', title: m.title || '', info: m.info || null, updated: m.updated || 0, nodes: old.nodes }];
        saveState();
      }
    }
    rebuild();
  }

  // ---------- подписки ----------
  function parseInfo(s) {
    var o = {};
    String(s || '').split(';').forEach(function (x) { var p = x.trim().split('='); if (p[0] && /^\d+$/.test(p[1] || '')) o[p[0]] = +p[1]; });
    return (o.total || o.expire || o.download || o.upload) ? { used: (o.upload || 0) + (o.download || 0), total: o.total || 0, expire: o.expire || 0 } : null;
  }
  function gbrief(g) { return { id: g.id, masked: g.url ? Sub.maskUrl(g.url) : '', manual: !g.url, title: g.title || '', info: g.info || null, updated: g.updated || 0, count: g.nodes.length }; }
  function payload(extra) {
    var list = [];
    groups.forEach(function (g) { g.nodes.forEach(function (n) { list.push({ n: n.name, p: n.proto, g: g.id, k: g.id + '|' + n.name }); }); });
    return Object.assign({ groups: groups.map(gbrief), nodes: list }, extra || {});
  }

  async function dev() {
    if (!device) { try { device = await MV.device(); } catch (e) { device = {}; } }
    return device;
  }
  // Загрузка идёт нативным HTTP-клиентом; при включённом VPN — через локальный вход ядра, чтобы работало, если сайт подписки заблокирован
  async function http(o) {
    var viaProxy = !!(cur && cur.up);
    try { return await MV.httpGet(Object.assign({}, o, { viaProxy: viaProxy })); }
    catch (e) { if (viaProxy) return await MV.httpGet(Object.assign({}, o, { viaProxy: false })); throw e; }
  }
  async function pull(url, gid) {
    var d = await dev();
    var r = await Sub.fetchSub(url, hwid(), { http: http, os: 'Android', release: d.release || '', model: d.model || 'Android' });
    var prev = cur && nodes[cur.index];
    var g = groups.filter(function (x) { return gid ? x.id === gid : x.url === url; })[0];
    if (!g) { g = { id: rid(), url: url }; groups.push(g); }
    g.url = url; g.nodes = r.nodes; g.title = r.title; g.info = parseInfo(r.info); g.updated = Date.now();
    rebuild(); remap(prev); saveState(); schedule();
    return payload({ added: r.nodes.length, gid: g.id });
  }
  function schedule() {
    clearInterval(timer); timer = null;
    var h = settings().updateHours;
    if (!h || !groups.some(function (g) { return g.url; })) return;
    timer = setInterval(function () { refreshAll().then(function (p) { cbSub(p); }, noop); }, h * 3600e3);
  }
  async function refreshAll() {
    var list = groups.filter(function (g) { return g.url; }), err = null, ok = 0, p = null;
    if (!list.length) throw new Error('Подписка не добавлена');
    for (var i = 0; i < list.length; i++) { try { p = await pull(list[i].url, list[i].id); ok++; } catch (e) { err = err || e; } }
    if (!ok) throw err;
    return p;
  }

  // ---------- IP и задержка через туннель ----------
  function parseIp(body) {
    var j; try { j = JSON.parse(body); } catch (e) { return null; }
    if (!j || j.status !== 'success' || !j.query) return null;
    return { ip: String(j.query), country: String(j.country || ''), cc: String(j.countryCode || ''), city: String(j.city || '') };
  }

  var isIp = function (h) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(':') >= 0; };
  var DNS_KEYS = ['cloudflare', 'google', 'quad9'];

  var mv = {
    init: async function () {
      restore();
      var st = null; try { st = await MV.status(); } catch (e) {}
      var running = !!(st && (st.state === 'on' || st.state === 'reconnecting' || st.state === 'blocked'));
      if (running) cur = { index: st.index, up: st.state === 'on' || st.state === 'reconnecting' };
      schedule();
      var s = settings(), lim = Math.max(1, s.updateHours || 12) * 3600e3;
      var stale = groups.some(function (g) { return g.url && (!g.updated || Date.now() - g.updated > lim); });
      return Object.assign(payload(), { settings: s, admin: true, stale: stale, resume: running, index: running ? st.index : -1 });
    },
    loadSub: async function (v) {
      v = String(v || '').trim();
      if (/^happ:\/\/crypt/i.test(v)) throw new Error('Зашифрованные ссылки Happ не поддерживаются. Попросите у провайдера обычную https-ссылку');
      v = v.replace(/^(happ|metervpn):\/\/add\/?/i, '');
      if (/^https?%3A/i.test(v)) { try { v = decodeURIComponent(v); } catch (e) {} }
      if (!v) throw new Error('Вставьте ссылку на подписку');
      if (/^https?:\/\//i.test(v)) return pull(v);
      var list = Sub.parseText(v);
      if (!list.length) throw new Error('Не удалось распознать ссылку или подписку');
      // отдельные ключи собираются в одну группу «Мои ключи»
      var g = groups.filter(function (x) { return !x.url; })[0], add = 0;
      if (!g) { g = { id: rid(), url: '', title: '', info: null, updated: 0, nodes: [] }; groups.push(g); }
      list.forEach(function (n) { if (!g.nodes.some(function (o) { return same(o, n); })) { g.nodes.push(n); add++; } });
      rebuild(); saveState(); schedule();
      return payload({ added: add, gid: g.id });
    },
    refresh: async function (id) {
      if (!id) return refreshAll();
      var g = groups.filter(function (x) { return x.id === id; })[0];
      if (!g || !g.url) throw new Error('Подписка не добавлена');
      return pull(g.url, g.id);
    },
    clearSub: async function (id) {
      var drop = id ? groups.filter(function (x) { return x.id === id; })[0] : null;
      var prev = cur && nodes[cur.index];
      var hit = !id || (drop && prev && drop.nodes.indexOf(prev) >= 0);
      if (hit) { cur = null; try { await MV.stop(); } catch (e) {} }
      groups = id ? groups.filter(function (x) { return x.id !== id; }) : [];
      rebuild(); if (!hit) remap(prev);
      saveState(); schedule();
      return payload();
    },
    ping: async function () {
      if (!nodes.length) return [];
      var r = await MV.ping({ targets: nodes.map(function (n) { return { host: n.host, port: n.port }; }), timeout: 3000 });
      return (r.ms || []).map(function (x) { return x >= 0 ? x : null; });
    },
    stats: async function () {
      var r = await MV.stats();
      return r && r.running ? { up: r.up, down: r.down } : null;
    },
    tunnelPing: async function () {
      if (!cur) return null;
      var t0 = Date.now();
      try { var r = await MV.proxyGet({ url: 'http://cp.cloudflare.com/generate_204', timeout: 6000 }); return r.status ? Date.now() - t0 : null; } catch (e) { return null; }
    },
    ipInfo: async function () {
      if (!cur) return null;
      try { var r = await MV.proxyGet({ url: 'http://ip-api.com/json/?fields=status,country,countryCode,city,query&lang=ru', timeout: 8000 }); return parseIp(r.body); } catch (e) { return null; }
    },
    setState: noop,
    onToggle: function (f) { cbToggle = f; },
    connect: async function (i) {
      var n = nodes[i];
      if (!n) throw new Error('Сервер не выбран');
      var s = settings();
      var st = await MV.status();
      if (st.state === 'on' && st.index === i && st.fp === fingerprint(n, s)) { cur = { index: i, up: true }; return { port: st.httpPort, mode: 'tun', note: '', systemProxy: false }; }
      var hosts = Sub.serverHosts(n);
      var res = await Promise.all([MV.ports({ preferred: s.port || 0 }), MV.resolve({ hosts: hosts.filter(function (h) { return !isIp(h); }) })]);
      var ports = res[0], pins = (res[1] && res[1].pins) || {};
      hosts.forEach(function (h) { if (!isIp(h) && !pins[h]) throw new Error('Не удалось определить адрес сервера ' + h + '. Проверьте интернет'); });
      var dnsKey = DNS_KEYS.indexOf(s.dns) >= 0 ? s.dns : 'cloudflare'; // «системный» DNS через туннель отдаёт утечки, поэтому DoH внутри туннеля
      var conf = Sub.buildConfig(n, ports.http, { bypassLan: s.bypassLan, sniffing: s.sniffing, dns: dnsKey, socksPort: ports.socks, pins: pins });
      var session = { config: JSON.stringify(conf), socks: ports.socks, http: ports.http, killSwitch: !!s.killSwitch, dns: dnsKey, index: i, name: n.name || '', fp: fingerprint(n, s) };
      cur = { index: i, up: false };
      try { await MV.start({ session: JSON.stringify(session) }); }
      catch (e) { cur = null; throw new Error(String((e && e.message) || e || 'Не удалось подключиться')); }
      cur = { index: i, up: true };
      return { port: ports.http, mode: 'tun', note: '', systemProxy: false };
    },
    disconnect: async function () { cur = null; try { await MV.stop(); } catch (e) {} },
    getSettings: async function () { return settings(); },
    setSettings: async function (p) { return saveSettings(p); },
    paste: async function () { try { var r = await MV.clipboard(); return String(r.text || '').slice(0, 20000); } catch (e) { return ''; } },
    zoom: function (f) { try { MV.setZoom({ factor: Math.min(1.5, Math.max(0.7, +f || 1)) }); } catch (e) {} },
    win: noop, rs: noop, rsStop: noop, onMax: noop, onAdmin: noop,
    openLink: function (k) { try { MV.openLink({ key: String(k) }); } catch (e) {} },
    onDeepLink: function (f) {
      cbDeep = f;
      MV.pendingLink().then(function (r) { if (r && r.url) f(clean(r.url)); }, noop);
    },
    onSub: function (f) { cbSub = f; },
    onDrop: function (f) { cbDrop = f; },
  };

  function fingerprint(n, s) { return [n.name, n.host, n.port, s.dns, s.bypassLan, s.sniffing, s.killSwitch].join('|'); }
  function clean(u) { u = String(u || ''); var v = u.replace(/^metervpn:\/\/add\/?/i, ''); try { if (v !== u) v = decodeURIComponent(v); } catch (e) {} return v === u ? u : v; }

  // События от службы VPN: обрыв, отключение из уведомления, отзыв разрешения
  try {
    MV.addListener('state', function (e) {
      if (!e) return;
      if (e.state === 'on') { if (cur) cur.up = true; return; }
      if (!cur) return;                              // отключение, начатое самим интерфейсом
      if (e.state === 'blocked') { cur.up = false; cbDrop(true); return; }
      if (e.state === 'off') { cur = null; cbDrop(false); }
    });
    MV.addListener('deepLink', function (e) { if (e && e.url) cbDeep(clean(e.url)); });
  } catch (e) { /* вне Android (проверка в браузере) */ }

  // Системная кнопка «Назад»: закрывает окна, возвращает на главную; на главной сворачивает приложение
  window.mv = mv;
  window.__mvTest = { settings: settings, fingerprint: fingerprint };
})();
