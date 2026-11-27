// 시연용 문자 업체 — 받은 요청(헤더 하나와 본문)을 찍는다. 실제 문자는 보내지 않는다.
// 실행: node demo/sms.js [포트=19200]  →  게이트웨이를 GUARD_SMS_URL=http://127.0.0.1:19200/send GUARD_SMS_TO=010-0000-0001 로 띄운다
'use strict';
const http = require('http');
const PORT = Number(process.argv[2] || 19200);
http.createServer((req, res) => {
  let b = '';
  req.on('data', c => (b += c));
  req.on('end', () => {
    const sk = req.headers['x-secret-key'];
    console.log('문자 요청 ▶ ' + req.method + ' ' + req.url + ' [' + req.headers['content-type'] + ']' + (sk ? ' X-Secret-Key(' + sk.length + '자)' : '') + ' ' + b);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"result":"ok"}');
  });
}).listen(PORT, '127.0.0.1', () => console.log('가짜 문자 업체 http://127.0.0.1:' + PORT + '/send'));
