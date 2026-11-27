// 사용 설명서 PDF 만들기 — node docs/build-manual.js
// 원본은 docs/moca-guard-manual.html 하나다. PDF 를 직접 고치지 않는다.
// 설치할 것 없음: Chrome 화면 없는 모드를 Node 내장 WebSocket(CDP)으로 부려 A4 로 인쇄하고 쪽 번호를 단다.
const { spawn } = require('child_process');
const fs = require('fs'), path = require('path'), os = require('os');
const SRC = path.join(__dirname, 'moca-guard-manual.html');
const OUT = path.join(__dirname, 'moca-guard-manual.pdf');
const CHROME = ['C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  '/usr/bin/google-chrome', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].find(p => fs.existsSync(p));
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

(async () => {
  if (!CHROME) throw new Error('Chrome 을 찾지 못했습니다');
  const udd = fs.mkdtempSync(path.join(os.tmpdir(), 'gman-'));
  const port = 9334;
  const ch = spawn(CHROME, ['--headless=new', '--remote-debugging-port=' + port, '--user-data-dir=' + udd, '--allow-file-access-from-files', 'about:blank'], { stdio: 'ignore' });
  let list;
  for (let i = 0; i < 40 && !list; i++) { try { list = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json(); } catch (e) { await sleep(250); } }
  const ws = new WebSocket(list.find(t => t.type === 'page').webSocketDebuggerUrl);
  await new Promise(r => ws.onopen = r);
  let id = 0; const pend = {};
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend[d.id]) { pend[d.id](d); delete pend[d.id]; } };
  const send = (method, params = {}) => new Promise(r => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })); });
  await send('Page.enable');
  await send('Page.navigate', { url: 'file:///' + SRC.replace(/\\/g, '/') });
  await sleep(2500);
  const foot = '<div style="width:100%;font-size:8px;color:#7a888c;padding:0 16mm;display:flex;justify-content:space-between;font-family:Malgun Gothic,sans-serif">'
    + '<span>MOCA Guard 사용 설명서</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>';
  const r = await send('Page.printToPDF', { preferCSSPageSize: true, printBackground: true, displayHeaderFooter: true,
    headerTemplate: '<span></span>', footerTemplate: foot, marginBottom: 0.7 });
  if (!r.result) throw new Error(JSON.stringify(r.error));
  fs.writeFileSync(OUT, Buffer.from(r.result.data, 'base64'));
  console.log('PDF', OUT, fs.statSync(OUT).size, 'bytes');
  ws.close(); ch.kill();
  await sleep(500); try { fs.rmSync(udd, { recursive: true, force: true }); } catch (e) { }
})().catch(e => { console.error(e); process.exit(1); });
