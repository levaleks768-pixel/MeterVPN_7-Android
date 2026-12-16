// Готовит www/ из интерфейса (web-src/index.html): подключает слой Android (mv-android.js, subscription.js) и стили android.css.
// Каждая замена проверяется: если интерфейс изменился и замена не нашла место, скрипт падает, а не молча выдаёт неработающую страницу.
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
const www = path.join(root, 'www');
let html = fs.readFileSync(path.join(root, 'web-src', 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(root, 'src', 'android.css'), 'utf8');

function rep(from, to, what) {
  if (!html.includes(from)) throw new Error('prepare-www: не найдено место для замены: ' + what);
  html = html.replace(from, () => to);
}

rep("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src data:; connect-src 'self'", 'CSP');
rep('</style></head><body>', '</style><style>\n' + css + '</style>\n<script src="subscription.js"></script><script src="mv-android.js"></script></head><body class="app android max">', 'head/body');

fs.mkdirSync(www, { recursive: true });
fs.writeFileSync(path.join(www, 'index.html'), html);
fs.copyFileSync(path.join(root, 'src', 'subscription.js'), path.join(www, 'subscription.js'));
fs.copyFileSync(path.join(root, 'src', 'mv-android.js'), path.join(www, 'mv-android.js'));
console.log('www готов:', fs.readdirSync(www).join(', '));
