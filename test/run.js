// Проверки без Android: разбор ссылок, сборка конфигурации ядра, загрузка подписки, слой mv-android.js
const assert = require('assert');
const Sub = require('../src/subscription');
let passed = 0, failed = 0;
const queue = [];
const test = (name, fn) => queue.push([name, fn]);

const vmessJson = { v: '2', ps: 'VM test', add: 'vm.example.com', port: '443', id: '11111111-1111-1111-1111-111111111111', aid: '0', scy: 'auto', net: 'ws', type: 'none', host: 'cdn.example.com', path: '/ws', tls: 'tls', sni: 'vm.example.com' };
const links = [
  'vless://22222222-2222-2222-2222-222222222222@vl.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp#VLESS%20Reality',
  'vmess://' + Buffer.from(JSON.stringify(vmessJson)).toString('base64'),
  'trojan://secretpass@tr.example.com:443?security=tls&sni=tr.example.com&type=ws&path=%2Ftr#Trojan',
  'ss://' + Buffer.from('aes-256-gcm:pa55word').toString('base64') + '@ss.example.com:8388#Shadow',
  'socks5://user:pw@sk.example.com:1080#Socks',
  'hysteria2://x@h.example.com:443#Unsupported',
];

test('parseText: vless, vmess, trojan, ss, socks; hysteria2 пропускается', () => {
  const n = Sub.parseText(links.join('\n'));
  assert.deepStrictEqual(n.map((x) => x.proto), ['vless', 'vmess', 'trojan', 'ss', 'socks']);
  assert.strictEqual(n[0].name, 'VLESS Reality');
  assert.strictEqual(n[0].out.streamSettings.security, 'reality');
  assert.strictEqual(n[0].out.settings.vnext[0].users[0].flow, 'xtls-rprx-vision');
  assert.strictEqual(n[1].out.streamSettings.network, 'ws');
  assert.strictEqual(n[3].out.settings.servers[0].method, 'aes-256-gcm');
  assert.strictEqual(n[3].out.settings.servers[0].password, 'pa55word');
  assert.deepStrictEqual(n[4].out.settings.servers[0].users, [{ user: 'user', pass: 'pw' }]);
});
test('parseText: подписка целиком в base64', () => {
  const n = Sub.parseText(Buffer.from(links.slice(0, 3).join('\n')).toString('base64'));
  assert.strictEqual(n.length, 3);
});
test('parseText: JSON-подписка Xray', () => {
  const j = JSON.stringify([{ remarks: 'J1', outbounds: [{ protocol: 'vless', settings: { vnext: [{ address: 'j.example.com', port: 443, users: [{ id: 'x' }] }] } }] }]);
  const n = Sub.parseText(j);
  assert.strictEqual(n.length, 1); assert.strictEqual(n[0].host, 'j.example.com'); assert.ok(n[0].full);
});
test('parseText: мусор не ломает разбор', () => {
  assert.deepStrictEqual(Sub.parseText('hello world'), []);
  assert.deepStrictEqual(Sub.parseText('vless://broken'), []);
});
test('buildConfig: SOCKS-вход для tun2socks, перехват DNS, закрепление IP сервера', () => {
  const [node] = Sub.parseText(links[2]);
  const c = Sub.buildConfig(node, 20001, { socksPort: 20002, dns: 'cloudflare', pins: { 'tr.example.com': '203.0.113.5' }, bypassLan: true });
  const tun = c.inbounds.find((i) => i.tag === 'tun');
  assert.strictEqual(tun.protocol, 'socks'); assert.strictEqual(tun.port, 20002); assert.strictEqual(tun.settings.udp, true);
  assert.ok(c.inbounds.find((i) => i.tag === 'in' && i.protocol === 'http' && i.port === 20001));
  assert.strictEqual(c.outbounds[0].settings.servers[0].address, '203.0.113.5');
  assert.strictEqual(c.outbounds[0].streamSettings.tlsSettings.serverName, 'tr.example.com');
  assert.ok(c.outbounds.some((o) => o.tag === 'dns-out'));
  assert.deepStrictEqual(c.routing.rules[0], { type: 'field', inboundTag: ['tun'], network: 'udp', port: '53', outboundTag: 'dns-out' });
  assert.ok(c.dns && c.dns.servers[0].startsWith('https://'));
  assert.ok(c.routing.rules.some((r) => r.ip && r.outboundTag === 'direct'));
  JSON.parse(JSON.stringify(c));
});
test('buildConfig: без socksPort поведение как на ПК', () => {
  const [node] = Sub.parseText(links[0]);
  const c = Sub.buildConfig(node, 20001, {});
  assert.strictEqual(c.inbounds.length, 1); assert.ok(!c.outbounds.some((o) => o.tag === 'dns-out'));
});
test('serverHosts', () => {
  assert.deepStrictEqual(Sub.serverHosts(Sub.parseText(links[0])[0]), ['vl.example.com']);
});
test('fetchSub: заголовки, срок и трафик, ошибки', async () => {
  const ok = await Sub.fetchSub('https://x/sub', 'hw', { http: async (o) => { assert.strictEqual(o.headers['x-hwid'], 'hw'); return { status: 200, headers: { 'profile-title': 'base64:' + Buffer.from('Мой VPN').toString('base64'), 'subscription-userinfo': 'upload=1; download=2; total=10' }, body: links[2] }; }, os: 'Android', release: '15', model: 'Pixel' });
  assert.strictEqual(ok.title, 'Мой VPN'); assert.strictEqual(ok.nodes.length, 1); assert.ok(ok.info.includes('total=10'));
  await assert.rejects(Sub.fetchSub('u', 'h', { http: async () => ({ status: 403, headers: {}, body: '' }) }), /лимит устройств/);
  await assert.rejects(Sub.fetchSub('u', 'h', { http: async () => ({ status: 404, headers: {}, body: '' }) }), /не найдена/);
  await assert.rejects(Sub.fetchSub('u', 'h', { http: async () => ({ status: 200, headers: {}, body: 'пусто' }) }), /нет поддерживаемых/);
  await assert.rejects(Sub.fetchSub('u', 'h', { http: async () => { throw new Error('Read timed out'); } }), /15 секунд/);
});
test('maskUrl скрывает токен', () => {
  assert.ok(!Sub.maskUrl('https://cdn.griffon-guard.com/sub/abcdef123456').includes('def123456'));
});

module.exports = { test, queue, assert };
if (require.main === module) {
  try { require('./adapter.test.js')(test, assert); } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; }
  (async () => {
    for (const [name, fn] of queue) {
      try { await fn(); passed++; console.log('ok   ' + name); }
      catch (e) { failed++; console.log('FAIL ' + name + '\n     ' + (e && e.stack || e)); }
    }
    console.log('\nПройдено: ' + passed + ', ошибок: ' + failed);
    process.exit(failed ? 1 : 0);
  })();
}
