// 시연용 웹훅 받는 쪽 — 슬랙·매터모스트 대신 받은 알림을 화면에 찍는다.
// 실행: node demo/webhook.js [포트=19100]  →  게이트웨이를 GUARD_ALERT_WEBHOOK=http://127.0.0.1:19100/hook 로 띄운다
'use strict';
const http = require('http');
const PORT = Number(process.argv[2] || 19100);
http.createServer((req, res) => {
  let b = '';
  req.on('data', c => (b += c));
  req.on('end', () => {
    try { const j = JSON.parse(b); console.log('알림 받음 ▶ ' + j.text.replace(/\n/g, ' / ')); } catch (e) { console.log('알림 받음(형식 다름) ▶ ' + b); }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
}).listen(PORT, '127.0.0.1', () => console.log('웹훅 받는 쪽 http://127.0.0.1:' + PORT + '/hook'));
