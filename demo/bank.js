// 시연용 가짜 은행 업무 시스템 — 보안 장치가 하나도 없다(일부러). MOCA Guard 를 이 앞에 세워 막아 본다.
// 실행: node demo/bank.js [포트=19000]
// 계정: hong/pass1234 · kim/pass1234 · lee/pass1234  (고객 정보는 전부 지어낸 값)
'use strict';
const http = require('http');
const crypto = require('crypto');

const PORT = Number(process.argv[2] || 19000);
const USERS = { hong: 'pass1234', kim: 'pass1234', lee: 'pass1234' };
const sessions = new Map(); // sid -> user

function page(res, status, body, headers) {
  res.writeHead(status, Object.assign({ 'Content-Type': 'text/html; charset=utf-8' }, headers || {}));
  res.end('<!doctype html><meta charset="utf-8"><body style="font-family:sans-serif;max-width:640px;margin:40px auto">' + body + '</body>');
}
function json(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function sid(req) {
  const m = /(?:^|;\s*)JSESSIONID=([^;]+)/.exec(req.headers.cookie || '');
  return m ? m[1] : null;
}
function readBody(req) {
  return new Promise(r => { let b = ''; req.on('data', c => (b += c)); req.on('end', () => r(b)); });
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const user = sessions.get(sid(req));

  if (req.method === 'GET' && url.pathname === '/') {
    return page(res, 200, '<h2>가짜은행 영업지원시스템</h2><form method="post" action="/login">'
      + '<p>아이디 <input name="username"></p><p>비밀번호 <input name="password" type="password"></p><button>로그인</button></form>');
  }
  if (req.method === 'POST' && url.pathname === '/login') {
    const p = new URLSearchParams(await readBody(req));
    const u = p.get('username'), pw = p.get('password');
    if (USERS[u] && USERS[u] === pw) {
      const s = crypto.randomBytes(16).toString('hex');
      sessions.set(s, u);
      res.writeHead(302, { Location: '/home', 'Set-Cookie': 'JSESSIONID=' + s + '; Path=/; HttpOnly' });
      return res.end();
    }
    return page(res, 401, '<p>아이디 또는 비밀번호가 틀립니다.</p><a href="/">다시</a>');
  }
  if (url.pathname === '/home') {
    if (!user) { res.writeHead(302, { Location: '/' }); return res.end(); }
    return page(res, 200, '<h2>' + user + ' 님 환영합니다</h2><p><a href="/customer/1">고객 1 조회</a></p>');
  }
  // 고객 목록 엑셀 받기 — 개인정보 다운로드(접속기록에 「다운로드」로 남는지 시연)
  if (url.pathname === '/customer/export/all') {
    if (!user) return json(res, 401, { msg: '로그인 필요' });
    res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="customers.csv"' });
    const rows = ['id,name,phone'];
    for (let i = 1; i <= 100; i++) rows.push(i + ',고객' + i + ',010-0000-' + String(i).padStart(4, '0'));
    const csv = rows.join(String.fromCharCode(10));
    return res.end(csv);
  }
  const m = /^\/customer\/(\d+)$/.exec(url.pathname);
  if (m) {
    if (!user) return json(res, 401, { msg: '로그인 필요' });
    const id = Number(m[1]);
    return json(res, 200, { id, name: '고객' + id, phone: '010-0000-' + String(id).padStart(4, '0'), address: '서울시 어딘가 ' + id + '번지' });
  }
  if (url.pathname === '/menu') return json(res, 200, { menus: ['고객조회', '대출', '예금'] });
  // BNK 사고형 — 인증 검사가 빠진 직원 목록 페이지(게이트웨이로는 고칠 수 없다 → 점검 도구가 찾아낸다)
  if (url.pathname === '/admin/staff') return json(res, 200, [{ name: '외주개발자1', phone: '010-1111-0001' }]);
  page(res, 404, '<p>없는 페이지</p>');
}).listen(PORT, '127.0.0.1', () => console.log('가짜은행 업무 시스템 http://127.0.0.1:' + PORT));
