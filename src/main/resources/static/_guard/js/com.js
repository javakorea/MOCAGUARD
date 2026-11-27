/* com.js — MOCA Guard 관제 업무 공통(프로젝트 소유).
 * 'com'/'tran' 은 엔진 것이 아니다. 엔진 전역 moca.$g(유틸)·moca.$t(통신)를 프로젝트 이름으로 위임한다(다른 MOCA 프로젝트와 같은 방식).
 * 위임은 this=엔진객체 로 묶어 복사한다 — 프로토타입만 걸면 엔진 가변상태(진행 카운터 등)가 갈라진다. */
function _mocaDelegate(engineObj) {
    var w = Object.create(engineObj);
    for (var k in engineObj) {
        if (typeof engineObj[k] === 'function') {
            w[k] = engineObj[k].bind(engineObj);
            Object.assign(w[k], engineObj[k]);
        }
    }
    return w;
}
var com = _mocaDelegate(moca.$g);
var tran = _mocaDelegate(moca.$t);
window.com = com;
window.tran = tran;
