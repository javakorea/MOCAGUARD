// 은행 사고 수법을 게이트웨이에 재현해 막히는지 본다.
// 실행: node demo/attack.js [게이트웨이=http://127.0.0.1:18443] [관리토큰=demo-token]
// 게이트웨이는 GUARD_OTP=true 로 띄워 둔다(5번 시나리오). 시나리오마다 끝나면 관리 API 로 잠금을 풀어 다음 시나리오가 이어지게 한다.
'use strict';
const crypto = require('crypto');

const GW = process.argv[2] || 'http://127.0.0.1:18443';
const TOKEN = process.argv[3] || 'demo-token';
const results = [];

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
async function login(user, pw, jar) {
  const r = await fetch(GW + '/login', {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'text/html' },
    body: new URLSearchParams({ username: user, password: pw }),
  });
  const sc = r.headers.get('set-cookie');
  if (sc && jar) { const m = /JSESSIONID=([^;]+)/.exec(sc); if (m) jar.sid = m[1]; }
  return r.status;
}
async function get(path, jar, accept) {
  return fetch(GW + path, { redirect: 'manual', headers: Object.assign({ Accept: accept || 'application/json' }, jar && jar.sid ? { Cookie: 'JSESSIONID=' + jar.sid } : {}) });
}
async function admin(path, body) {
  const r = await fetch(GW + '/_guard/api/' + path, { method: body ? 'POST' : 'GET', headers: { 'X-Guard-Token': TOKEN, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return r.json();
}
async function unlockAll() {
  for (const l of await admin('locks')) await admin('unlock', { key: l.key });
}
function totp(secretB32, t = Date.now()) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of secretB32) bits += A.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(Math.floor(t / 1000 / 30)));
  const h = crypto.createHmac('sha1', key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, '0');
}
function check(name, ok, detail) { results.push({ name, ok, detail }); console.log((ok ? '  ✔ ' : '  ✘ ') + name + ' — ' + detail); }

(async () => {
  await unlockAll();

  console.log('\n[1] KB국민은행형 — 한 계정에 비밀번호 대입');
  const codes = [];
  for (let i = 0; i < 7; i++) codes.push(await login('hong', 'wrong' + i));
  check('6번째부터 계정 잠금(423)', codes[5] === 423 && codes[6] === 423, '응답 ' + codes.join(','));
  check('잠긴 뒤에는 맞는 비밀번호도 거절', (await login('hong', 'pass1234')) === 423, '정상 비밀번호로도 423');
  await unlockAll();

  console.log('\n[2] 신한은행형 — 샌 계정 목록을 한 IP 에서 돌려 넣기(계정 대입)');
  const leaked = ['user01', 'user02', 'user03', 'user04', 'user05', 'user06'];
  const s2 = [];
  for (const u of leaked) s2.push(await login(u, 'leaked-pw'));
  const after = await login('kim', 'pass1234');
  check('계정 5개 실패 뒤 IP 차단(429)', s2[5] === 429 && after === 429, '응답 ' + s2.join(',') + ' → 정상 계정도 ' + after);
  await unlockAll();

  console.log('\n[3] 하나은행형 — 자동화 도구가 사람이 못 낼 속도로 접근');
  let blockedAt = 0;
  for (let i = 1; i <= 80; i++) { const r = await get('/menu'); if (r.status === 429) { blockedAt = i; break; } }
  check('10초에 60회 넘는 순간 차단', blockedAt === 61, blockedAt ? blockedAt + '번째 요청에서 429' : '차단 안 됨');
  await unlockAll();

  console.log('\n[4] 비밀번호를 훔쳐도 OTP 없이는 못 들어간다');
  const enr = await admin('otp/enroll', { username: 'lee' });
  const jar = {};
  const st = await login('lee', 'pass1234', jar);
  const home1 = await get('/home', jar, 'text/html');
  check('비밀번호 통과 뒤 /home 은 OTP 화면으로', st === 302 && home1.status === 302 && /\/_guard\/otp\.html/.test(home1.headers.get('location') || ''),
    '로그인 ' + st + ' → /home ' + home1.status + ' ' + home1.headers.get('location'));
  const bad = await (await fetch(GW + '/_guard/otp/verify', { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: 'JSESSIONID=' + jar.sid }, body: JSON.stringify({ code: '000000' }) })).json();
  const good = await (await fetch(GW + '/_guard/otp/verify', { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: 'JSESSIONID=' + jar.sid }, body: JSON.stringify({ code: totp(enr.secret), next: '/home' }) })).json();
  const home2 = await get('/home', jar, 'text/html');
  check('틀린 OTP 는 거절, 맞는 OTP 뒤에야 /home 200', bad.ok === false && good.ok === true && home2.status === 200, '틀린 번호 ' + bad.ok + ' · 맞는 번호 ' + good.ok + ' · /home ' + home2.status);

  console.log('\n[5] 뚫린 세션이 고객 정보를 긁어 가기(과다 조회)');
  let alertSeen = false, blockAt = 0;
  for (let i = 1; i <= 110; i++) {
    const r = await get('/customer/' + i, jar);
    if (r.status === 403) { blockAt = i; break; }
    if (i === 35) alertSeen = (await admin('events?limit=20&level=WARN')).some(e => e.TYPE === 'SENSITIVE_ALERT');
    await sleep(220); // 자동화 차단(10초 60회)에 먼저 걸리지 않게 — 이 속도로도 10분에 100건이면 과다 조회로 잡힌다
  }
  check('30건 넘으면 경고 기록', alertSeen, alertSeen ? '경고 기록 있음' : '경고 없음');
  check('100건 넘는 순간 세션 차단', blockAt === 101, blockAt ? blockAt + '번째 조회에서 403' : '차단 안 됨');
  await unlockAll();

  const ok = results.filter(r => r.ok).length;
  console.log('\n결과: ' + ok + '/' + results.length + ' 통과');
  process.exit(ok === results.length ? 0 : 1);
})().catch(e => { console.error(e); process.exit(2); });
