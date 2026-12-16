// Проверка mv-android.js на имитации нативного плагина: подписка, подключение, события
const fs = require('fs'), vm = require('vm'), path = require('path');
const Sub = require('../src/subscription');

function make() {
  const store = {}, listeners = {}, calls = [];
  let state = { state: 'off', index: -1, httpPort: 0, fp: '' };
  const link = 'vless://22222222-2222-2222-2222-222222222222@vl.example.com:443?security=tls&sni=vl.example.com#Один\nss://' + Buffer.from('aes-256-gcm:pw').toString('base64') + '@1.2.3.4:8388#Два';
  const plugin = {
    addListener: (e, f) => { listeners[e] = f; return Promise.resolve({}); },
    status: async () => state, device: async () => ({ release: '15', model: 'Pixel' }),
    ports: async () => ({ http: 20001, socks: 20002 }),
    resolve: async (o) => ({ pins: Object.fromEntries(o.hosts.map((h) => [h, '203.0.113.9'])) }),
    start: async (o) => { calls.push(['start', JSON.parse(o.session)]); const s = JSON.parse(o.session); state = { state: 'on', index: s.index, httpPort: s.http, fp: s.fp }; },
    stop: async () => { calls.push(['stop']); state = { state: 'off', index: -1, httpPort: 0, fp: '' }; },
    httpGet: async (o) => { calls.push(['http', o.url, o.viaProxy]); return { status: 200, headers: { 'profile-title': 'T' }, body: link }; },
    ping: async (o) => ({ ms: o.targets.map((t, i) => (i ? -1 : 42)) }),
    stats: async () => ({ running: true, up: 5, down: 9 }),
    proxyGet: async () => ({ status: 200, body: '{"status":"success","query":"9.9.9.9","country":"Финляндия","countryCode":"FI","city":"Хельсинки"}' }),
    pendingLink: async () => ({ url: 'metervpn://add/' + encodeURIComponent('https://x.y/sub/abc') }),
    clipboard: async () => ({ text: ' vless://x ' }), openLink: () => {}, setZoom: () => {},
  };
  const win = { Capacitor: { Plugins: { MeterVpn: plugin } }, MVSub: Sub, crypto: require('crypto').webcrypto };
  win.window = win;
  const ctx = vm.createContext({ window: win, localStorage: { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } }, crypto: win.crypto, setInterval: () => 0, clearInterval: () => {}, console, Date, JSON, Promise, Object, Array, Number, String, Math, Uint8Array });
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'src', 'mv-android.js'), 'utf8'), ctx);
  return { mv: win.mv, calls, listeners, store };
}

module.exports = (test, assert) => {
  test('adapter: подписка → список серверов → подключение через VPN', async () => {
    const { mv, calls } = make();
    const init = await mv.init();
    assert.strictEqual(init.admin, true); assert.strictEqual(init.nodes.length, 0);
    const p = await mv.loadSub('https://prov.example/sub/token123');
    assert.strictEqual(p.nodes.map((n) => n.n).join(','), 'Один,Два');
    assert.strictEqual(p.groups[0].title, 'T'); assert.strictEqual(p.groups.length, 1); assert.strictEqual(p.nodes[0].g, p.groups[0].id);
    const r = await mv.connect(0);
    assert.strictEqual(r.mode, 'tun'); assert.strictEqual(r.port, 20001);
    const s = calls.find((c) => c[0] === 'start')[1];
    const conf = JSON.parse(s.config);
    assert.ok(conf.inbounds.some((i) => i.protocol === 'socks' && i.port === 20002));
    assert.strictEqual(conf.outbounds[0].settings.vnext[0].address, '203.0.113.9');
    assert.strictEqual(s.dns, 'cloudflare');
    assert.strictEqual(JSON.stringify(await mv.stats()), '{"up":5,"down":9}');
    assert.strictEqual((await mv.ipInfo()).cc, 'FI');
    assert.strictEqual(JSON.stringify(await mv.ping()), '[42,null]');
    await mv.disconnect();
    assert.strictEqual(calls.filter((c) => c[0] === 'stop').length, 1);
  });
  test('adapter: повторное подключение к тому же серверу не перезапускает туннель', async () => {
    const { mv, calls } = make();
    await mv.loadSub('https://prov.example/sub/t'); await mv.connect(1); await mv.connect(1);
    assert.strictEqual(calls.filter((c) => c[0] === 'start').length, 1);
  });
  test('adapter: подписки по happ://crypt отклоняются честно', async () => {
    const { mv } = make();
    await assert.rejects(mv.loadSub('happ://crypt5/AAAA'), /не поддерживаются/);
  });
  test('adapter: ключ вставлен вместо ссылки', async () => {
    const { mv } = make();
    const p = await mv.loadSub('ss://' + Buffer.from('aes-256-gcm:pw').toString('base64') + '@1.2.3.4:8388#Solo');
    assert.strictEqual(p.nodes.length, 1); assert.strictEqual(p.groups[0].manual, true); assert.strictEqual(p.groups[0].masked, '');
  });
  test('adapter: обрыв из службы доходит до интерфейса, отключение из интерфейса — нет', async () => {
    const { mv, listeners } = make();
    const drops = []; mv.onDrop((b) => drops.push(b));
    await mv.loadSub('https://prov.example/sub/t'); await mv.connect(0);
    listeners.state({ state: 'blocked' });
    assert.deepStrictEqual(drops, [true]);
    await mv.connect(0); listeners.state({ state: 'off' });
    assert.deepStrictEqual(drops, [true, false]);
    await mv.connect(0); await mv.disconnect(); listeners.state({ state: 'off' });
    assert.deepStrictEqual(drops, [true, false]);
  });
  test('adapter: настройки — только допустимые значения, TUN/системный прокси выключены', async () => {
    const { mv } = make();
    const s = await mv.setSettings({ dns: 'evil', killSwitch: true, updateHours: 7, port: 80, tun: true });
    assert.strictEqual(s.dns, 'system'); assert.strictEqual(s.killSwitch, true); assert.strictEqual(s.updateHours, 12); assert.strictEqual(s.port, 0); assert.strictEqual(s.tun, false);
  });
  test('adapter: ссылка metervpn://add/ при запуске', async () => {
    const { mv } = make();
    const got = await new Promise((res) => mv.onDeepLink(res));
    assert.strictEqual(got, 'https://x.y/sub/abc');
  });

  test('adapter: несколько подписок, отдельные ключи в одной группе, повтор той же ссылки обновляет группу', async () => {
    const { mv } = make();
    await mv.loadSub('https://a.example/sub/1');
    let p = await mv.loadSub('https://b.example/sub/2');
    assert.strictEqual(p.groups.length, 2); assert.strictEqual(p.nodes.length, 4);
    assert.strictEqual(p.nodes[2].g, p.groups[1].id);
    p = await mv.loadSub('https://a.example/sub/1');
    assert.strictEqual(p.groups.length, 2);
    const key = 'ss://' + Buffer.from('aes-256-gcm:pw').toString('base64') + '@5.6.7.8:8388#K';
    p = await mv.loadSub(key); assert.strictEqual(p.groups.length, 3); assert.strictEqual(p.added, 1);
    p = await mv.loadSub(key); assert.strictEqual(p.groups.length, 3); assert.strictEqual(p.added, 0);
    assert.strictEqual((await mv.ping()).length, 5);
    const r = await mv.connect(2); assert.strictEqual(r.mode, 'tun');
  });
  test('adapter: удаление подписки — подключённая отключается, другая не трогает туннель', async () => {
    const { mv, calls } = make();
    await mv.loadSub('https://a.example/sub/1');
    const p = await mv.loadSub('https://b.example/sub/2');
    await mv.connect(3);
    let q = await mv.clearSub(p.groups[0].id);
    assert.strictEqual(q.groups.length, 1); assert.strictEqual(calls.filter((c) => c[0] === 'stop').length, 0);
    q = await mv.clearSub(q.groups[0].id);
    assert.strictEqual(q.nodes.length, 0); assert.strictEqual(calls.filter((c) => c[0] === 'stop').length, 1);
  });
  test('adapter: refresh одной подписки и всех', async () => {
    const { mv, calls } = make();
    await mv.loadSub('https://a.example/sub/1');
    const p = await mv.loadSub('https://b.example/sub/2');
    const before = calls.filter((c) => c[0] === 'http').length;
    await mv.refresh(p.groups[1].id); assert.strictEqual(calls.filter((c) => c[0] === 'http').length, before + 1);
    await mv.refresh(); assert.strictEqual(calls.filter((c) => c[0] === 'http').length, before + 3);
    await assert.rejects(mv.refresh('nope'), /не добавлена/);
  });
  test('adapter: переход со старой версии с одной подпиской', async () => {
    const { mv, store } = make();
    const nodes = Sub.parseText('ss://' + Buffer.from('aes-256-gcm:pw').toString('base64') + '@1.2.3.4:8388#Old');
    store['mv.cache'] = JSON.stringify({ nodes, meta: { title: 'Старая', info: null, updated: 5 } });
    store['mv.cfg'] = JSON.stringify({ url: 'https://old.example/sub/x' });
    const i = await mv.init();
    assert.strictEqual(i.groups.length, 1); assert.strictEqual(i.groups[0].title, 'Старая'); assert.strictEqual(i.nodes[0].n, 'Old');
  });
};
