// 시연용 SIEM 수신기 — syslog(UDP·TCP 같은 포트)로 오는 줄을 그대로 찍는다.
// 실행: node demo/siem.js [포트=5514]  →  게이트웨이를 GUARD_SIEM_HOST=127.0.0.1 GUARD_SIEM_PORT=5514 (GUARD_SIEM_PROTOCOL=tcp) 로 띄운다
'use strict';
const dgram = require('dgram');
const net = require('net');
const PORT = Number(process.argv[2] || 5514);
const show = (via, line) => { if (line.trim()) console.log('SIEM(' + via + ') ▶ ' + line.trim()); };
dgram.createSocket('udp4').on('message', m => show('udp', m.toString('utf8'))).bind(PORT, '127.0.0.1');
net.createServer(s => {
  let buf = '';
  s.on('data', d => {
    buf += d.toString('utf8');
    let i;
    while ((i = buf.indexOf(String.fromCharCode(10))) >= 0) { show('tcp', buf.slice(0, i)); buf = buf.slice(i + 1); }
  });
}).listen(PORT, '127.0.0.1', () => console.log('SIEM 수신기 udp/tcp 127.0.0.1:' + PORT));
