// Готовит нативные части для Android (arm64-v8a):
//  1) ядро Xray (официальный релиз, проверка SHA-256) → jniLibs/arm64-v8a/libxray.so
//  2) tun2socks (hev-socks5-tunnel, фиксированная версия) собирается через ndk-build → jniLibs/arm64-v8a/libhev-socks5-tunnel.so
// Нужны: Node 18+, git, unzip (Linux/macOS) или tar (Windows 10+), Android NDK (переменная ANDROID_NDK_HOME или папка ndk в Android SDK).
const { execFileSync, spawnSync } = require('child_process'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = path.join(__dirname, '..');
const jni = path.join(root, 'android', 'app', 'src', 'main', 'jniLibs', 'arm64-v8a');
const work = path.join(root, 'build', 'native');
const HEV_COMMIT = '74a76b9eca60f34b72f333f8664d353a0c9adf20';
const force = process.argv.includes('--force');
const win = process.platform === 'win32';
fs.mkdirSync(jni, { recursive: true });

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
async function get(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error('Не удалось скачать ' + url + ': HTTP ' + r.status);
  return Buffer.from(await r.arrayBuffer());
}
function run(cmd, args, opts) {
  const r = spawnSync(cmd, args, { stdio: 'inherit', shell: win && /\.(cmd|bat)$/i.test(cmd), ...opts });
  if (r.status !== 0) throw new Error('Команда завершилась с ошибкой: ' + cmd + ' ' + args.join(' '));
}

async function xray() {
  const out = path.join(jni, 'libxray.so');
  if (fs.existsSync(out) && !force) { console.log('Xray уже есть:', out); return; }
  const base = 'https://github.com/XTLS/Xray-core/releases/latest/download/Xray-android-arm64-v8a.zip';
  const buf = await get(base);
  const got = sha256(buf);
  const dgst = (await get(base + '.dgst')).toString();
  const m = dgst.match(/SHA2?-?256\s*=\s*([0-9a-f]{64})/i);
  if (!m) throw new Error('В .dgst нет SHA-256, ядро не принято. SHA-256 архива: ' + got);
  if (m[1].toLowerCase() !== got) throw new Error('Контрольная сумма Xray не совпала! Ожидалось ' + m[1] + ', получено ' + got);
  console.log('Контрольная сумма Xray совпала (SHA-256)');
  const dir = path.join(work, 'xray');
  fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true });
  const zip = path.join(dir, 'xray.zip');
  fs.writeFileSync(zip, buf);
  if (win) run('tar', ['-xf', zip, '-C', dir]); else run('unzip', ['-o', '-q', zip, '-d', dir]);
  fs.copyFileSync(path.join(dir, win ? 'xray' : 'xray'), out);
  console.log('Xray установлен:', out);
}

function findNdk() {
  const e = process.env;
  if (e.ANDROID_NDK_HOME && fs.existsSync(e.ANDROID_NDK_HOME)) return e.ANDROID_NDK_HOME;
  if (e.ANDROID_NDK_ROOT && fs.existsSync(e.ANDROID_NDK_ROOT)) return e.ANDROID_NDK_ROOT;
  const sdks = [e.ANDROID_HOME, e.ANDROID_SDK_ROOT, e.LOCALAPPDATA && path.join(e.LOCALAPPDATA, 'Android', 'Sdk'), e.HOME && path.join(e.HOME, 'Android', 'Sdk')].filter(Boolean);
  for (const s of sdks) {
    const d = path.join(s, 'ndk');
    if (fs.existsSync(d)) {
      const v = fs.readdirSync(d).filter((x) => /^\d/.test(x)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
      if (v.length) return path.join(d, v[v.length - 1]);
    }
  }
  throw new Error('Не найден Android NDK. Установите его (Android Studio → SDK Manager → SDK Tools → NDK) или задайте ANDROID_NDK_HOME');
}

function hev() {
  const out = path.join(jni, 'libhev-socks5-tunnel.so');
  if (fs.existsSync(out) && !force) { console.log('tun2socks уже есть:', out); return; }
  const ndk = findNdk();
  console.log('NDK:', ndk);
  const dir = path.join(work, 'jni');
  if (!fs.existsSync(path.join(dir, '.git'))) {
    fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(work, { recursive: true });
    run('git', ['clone', 'https://github.com/heiher/hev-socks5-tunnel.git', dir]);
  }
  run('git', ['-C', dir, 'fetch', '--quiet', 'origin']);
  run('git', ['-C', dir, 'checkout', '--quiet', HEV_COMMIT]);
  run('git', ['-C', dir, 'submodule', 'update', '--init', '--recursive']);
  fs.rmSync(path.join(work, 'libs'), { recursive: true, force: true });
  run(path.join(ndk, win ? 'ndk-build.cmd' : 'ndk-build'), ['-C', work, 'NDK_PROJECT_PATH=.', 'APP_BUILD_SCRIPT=jni/Android.mk', 'NDK_APPLICATION_MK=jni/Application.mk', 'APP_ABI=arm64-v8a', '-j4']);
  const built = path.join(work, 'libs', 'arm64-v8a', 'libhev-socks5-tunnel.so');
  if (!fs.existsSync(built)) throw new Error('ndk-build не создал libhev-socks5-tunnel.so');
  fs.copyFileSync(built, out);
  console.log('tun2socks собран:', out);
}

(async () => {
  try { await xray(); hev(); console.log('Нативные части готовы'); }
  catch (e) { console.error('ОШИБКА: ' + e.message); process.exit(1); }
})();
