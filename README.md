# MOCA Guard

은행·공공기관의 **내부 업무 시스템(직원·제휴사용 화면) 앞에 세우는 보안 게이트웨이**.
보호할 시스템의 코드를 한 줄도 고치지 않고, 그 앞에서 모든 요청을 받아 검사한 뒤 넘긴다.

2026년 9~10월 신한·KB국민·하나·BNK부산은행 정보 유출 사고는 모두 「직원·제휴사용 시스템의 로그인 관문」이 뚫린 사고였다.
MOCA Guard 는 그 공통 구멍을 앞단에서 막는다.

| 사고 유형 | 수법 | MOCA Guard 가 하는 일 |
|---|---|---|
| KB국민은행형 | 한 계정에 비밀번호 무작위 대입 | 계정당 실패 5회(10분) → 계정 30분 잠금. 잠긴 동안은 맞는 비밀번호도 거절 |
| 신한은행형 | 다른 곳에서 샌 계정을 돌려 넣기(크리덴셜 스터핑) | 한 IP 가 계정 5개 이상으로 실패 → IP 60분 차단 |
| 하나은행형 | 자동화 도구(해킹 에이전트)의 비정상 접근 | 한 IP 가 10초에 60회 넘게 요청 → 15분 차단 |
| (공통) 계정 탈취 | 비밀번호가 새면 그대로 들어옴 | 비밀번호 통과 뒤 **2단계 인증(OTP)** 을 게이트웨이가 요구 |
| (공통) 대량 조회 | 뚫린 세션이 고객 정보를 긁어 감 | 고객 정보 경로를 10분에 30건 넘게 열면 경고, 100건 넘으면 세션 차단 |
| (공통) 외부 노출 | 내부 시스템이 인터넷에 열림 | 허용 대역(사내망·VPN) 밖 접속은 403 |

BNK부산은행형(「인증이 빠진 페이지」)은 보호할 시스템 자체의 결함이라 앞단에서 고칠 수 없다 — 함께 든 **자동 점검 도구**가 찾아낸다(아래).
게이트웨이는 업무 시스템이 빠뜨린 보안 헤더(nosniff·SAMEORIGIN·Referrer-Policy)와 쿠키 속성(HttpOnly·SameSite·Secure)도 채워 준다.

## 개인정보 접속기록 — 안전성 확보조치 기준 제8조

게이트웨이를 지나는 요청 중 고객 정보 경로(`guard.audit.paths` — `/customer/{id}` 의 `{id}` 가 정보주체 번호)·다운로드 경로·첨부 파일 응답을
**계정 · 접속일시 · 접속지(IP) · 정보주체 번호 · 수행업무(조회·수정·삭제·다운로드)** 로 남긴다. 업무 시스템을 고치지 않고 접속기록을 갖출 수 있다.

- **위·변조 방지** — 행마다 앞 행의 해시를 이은 SHA-256(해시 사슬). 중간 행을 고치거나 지우면 검사가 그 번호를 짚는다.
  DB 를 통째로 다시 쓰면 사슬도 다시 만들 수 있으므로, 월간 점검의 「마지막 해시」를 출력·결재 문서로 밖에 남겨 대조한다.
- **보관** — 기본 730일(2년), 지난 것은 매일 03:30 지운다(남은 첫 행부터 사슬 검사가 이어진다).
- **월간 점검**(관제 화면 「월간 점검」 · `GET /_guard/api/audit/report?month=yyyy-MM`) — 사람별 처리 현황과 소명 대상:
  대량 처리(하루 서로 다른 고객 `mass-distinct` 명 이상) · 업무 시간 외(`work-hours` 밖·주말) · 다운로드(사유 확인) · 로그인 확인 안 된 처리.
- **찾기** — 「고객 2번을 누가 봤나」·「이 직원이 무엇을 봤나」(`/_guard/api/audit?subject=&user=&from=&to=`). 찾기·점검·내려받기 자체도 기록에 남는다.
- **월간 점검 PDF**(관제 화면 「PDF 받기」 · `GET /_guard/api/audit/pdf?month=yyyy-MM`) — 출력해 결재받는 문서: 요약 · 위·변조 검사와 마지막 해시 ·
  소명 대상 표(대량 처리·업무 시간 외에 「소명·조치」 칸, 다운로드에 「다운로드 사유」 칸) · 사람별 현황 · 점검 의견 · 점검자/개인정보 보호책임자 서명란.
  한글 글꼴 규칙은 점검 보고서 PDF 와 같다(`GUARD_PDF_FONT`).
- **CSV 내려받기** — 한 달 치(엑셀용, 기준 항목 + 해시).
- 세션 → 사용자 대응은 DB(GUARD_SESSION)에도 두어 게이트웨이를 다시 띄워도 누가 했는지 남는다(7일 보관).

2026-11-06 가짜 은행 확인: kim 이 고객 25명 조회 + 고객 목록 받기, lee 가 2명 조회 → 29건 기록 · 「고객 2번」 찾기에 kim·lee ·
다운로드 1건(2,597바이트) · 게이트웨이 재기동 뒤에도 kim 으로 기록 · 위·변조 검사 이상 없음. 행 하나를 고치면 그 번호에서 검사가 깨지는 것은 시험(AuditLogTest)으로 확인.

## 자동 점검 도구 — 영업용 「진단 보고서」

고객 시스템을 밖에서 점검해 위 사고 유형별로 방어가 있는지 보고서(HTML·PDF·JSON)로 낸다. 게이트웨이를 띄우지 않고 점검만 한다.

PDF 는 A4(요약 칸 · 한눈에 보기 표 · 항목별 결과와 권고 · 쪽 번호)로 메일·결재 첨부용이다. 한글 글꼴은 저장소에 싣지 않고 그 PC 의 TrueType 글꼴을
문서에 심는다(쓴 글자만) — 맑은 고딕 → 나눔고딕 순으로 찾고, 다른 글꼴은 `GUARD_PDF_FONT`(·`GUARD_PDF_FONT_BOLD`)로 준다.
한글 `.ttf` 가 없으면(리눅스 기본 Noto CJK 는 `.ttc`·CFF 라 안 됨) PDF 만 건너뛰고 경고를 남긴다.

```bash
java -jar target/moca-guard.jar scan 점검설정.json [보고서폴더=scan-reports]
```

| 점검 | 하는 일 | 관련 사고 |
|---|---|---|
| exposure | (사외에서 돌릴 때) 로그인 화면이 인터넷에 열려 있는지 | 공통 |
| headers | 보안 헤더·세션 쿠키 속성 | 기본 위생 |
| mfa | 시험 계정으로 로그인한 뒤 추가 인증을 묻는지 · 로그인 뒤 페이지 모으기 | 계정 탈취 |
| unauth | 모은 페이지·지정한 페이지를 로그인 없이 열어 봄 | BNK부산은행형 |
| idor | 시험 계정으로 로그인한 채 주소의 번호만 남의 것으로 바꿔 열어 봄(`idor` 설정: `path` 의 `{id}`·`ownIds`·`otherIds`) | 권한 검사 누락 |
| bruteforce | 시험 계정에 틀린 비밀번호를 넣어 잠기는지 | KB국민은행형 |
| burst | 쉬지 않고 요청해 막히는지 | 하나은행형 |
| stuffing | 지어낸 계정 이름 여러 개로 실패해 IP 가 막히는지 | 신한은행형 |

**안전장치** — `authorizedBy`(점검 대상 기관의 승인: 누가·언제)가 비면 실행하지 않는다. 시험 계정과 지어낸 계정 이름만 쓰고,
횟수는 상한(대입 20 · 계정 대입 20 · 고속 접근 300)을 넘지 못한다. 실제 직원 계정을 넣지 않는다 — 점검 뒤 시험 계정이 잠긴다.
계정·IP 를 잠그는 점검(bruteforce·burst·stuffing)은 뒤에 돌고, 앞 점검 때문에 이미 차단돼 판단할 수 없으면 「확인 불가」로 적는다(그 항목만 `checks` 로 다시 돌린다).
종료 코드: 0 위험 없음 · 1 위험 있음 · 2 실행 오류.

설정 예: `demo/scan-bank.json`(맨몸 가짜 은행) · `demo/scan-guarded.json`(MOCA Guard 앞단).

2026-11-06 비교:

| | 맨몸 가짜 은행 | MOCA Guard 앞단 |
|---|---|---|
| 보안 헤더·쿠키 | 주의(3개 빠짐) | 안전 |
| 2단계 인증 | 위험 | 안전 |
| 로그인 없이 열리는 페이지 | 위험(2개) | 위험(2개) — 업무 시스템에서 고쳐야 함 |
| 권한 검사 누락(남의 번호) | 위험(3건 열림) | 확인 불가 — OTP 관문에서 멈춤(업무 시스템 자체 점검 필요) |
| 비밀번호 대입 | 위험(8번 틀려도 들어감) | 안전(6번째 잠금) |
| 자동화 고속 접근 | 위험(100회 무사통과) | 안전 |
| 계정 대입 | 위험 | 안전(6번째 IP 차단 — 단독 재점검) |

## 구조

```
사용자 ─▶ MOCA Guard(:8443) ─▶ 보호할 업무 시스템(upstream)
           ├ 1. IP 허용 목록
           ├ 2. 자동화 접근 차단
           ├ 3. 로그인 방어(대입·계정 대입)
           ├ 4. 2단계 인증(OTP, RFC 6238 — 표준 OTP 앱과 호환)
           ├ 5. 고객 정보 조회량 감시
           └ 접속 기록(SQLite) · 관제 화면 /_guard/index.html(MOCA)
```

- 자바 17 · Spring Boot 3.2.5 · SQLite. 외부 보안 라이브러리 없이 구현(폐쇄망 반입 심사를 줄이려고).
- 세션 쿠키 값은 저장하지 않고 해시 앞부분만 기록한다. OTP 비밀값은 AES-256-GCM 으로 잠가 저장한다.

## SIEM 연동 · 문자 알림

- **SIEM** — 탐지·차단 기록을 syslog(RFC 5424, 시설 local4)로 보낸다. 형식은 **CEF**(ArcSight·QRadar·Splunk 가 바로 읽는다 — 기본) 또는 한 줄 JSON,
  전송은 UDP(기본) 또는 TCP(줄바꿈 구분, 끊기면 다시 붙음). `guard.siem.level` 이상만, `audit: true` 면 개인정보 접속기록도 보낸다(PRIVACY_ACCESS).
  CEF 칸: `rt`(시각) · `src`(IP) · `suser`(계정) · `request`(경로) · `msg`(내용) · 접속기록은 `act`(업무) · `duser`(정보주체 번호) · `outcome`·`out`.
  보내기는 별도 스레드 하나 — SIEM 이 느리거나 꺼져도 요청 처리를 붙잡지 않고, 대기열(1만 건)이 넘치면 버린 수를 로그로 남긴다.
- **문자** — 문자 업체 HTTP API 로 보낸다. 업체마다 모양이 달라 `guard.sms.body` 템플릿의 `{to}`·`{text}` 를 받는 사람마다 채운다
  (JSON 이면 JSON 문자열로, form 이면 URL 인코딩으로). 업체 인증 값은 `guard.sms.headers`. 문구는 단문(90바이트)에 맞게 짧다 —
  「[MOCA Guard] 차단 계정 잠금 hong 10.1.1.5」. 기준 수준(기본 BLOCK)·같은 일 5분에 한 번은 웹훅과 같다.

- **업체 설정 묶음** — NHN Cloud Notification SMS: `SPRING_PROFILES_ACTIVE=nhnsms` + 값 세 개(`NHN_SMS_APPKEY`·`NHN_SMS_SECRET`·`NHN_SMS_SENDNO`)
  (`src/main/resources/application-nhnsms.yml`). 다른 업체는 같은 모양으로 `application-<업체>.yml` 을 더한다.
- **비밀값 파일** — 실행 폴더의 `guard-local.yml`(저장소 밖, .gitignore)을 자동으로 읽는다. 견본 `guard-local.yml.example`.
- **문자 시험** — `POST /_guard/api/sms/test`(X-Guard-Token): 공격 없이 받는 사람마다 한 통씩 보내고 업체 응답을 돌려준다(번호는 뒤 4자리만 기록).
  업체는 실패도 HTTP 200 으로 주는 일이 많아 응답 본문 앞부분을 로그에 남긴다.

2026-11-06 확인: 공격 시연(8/8)을 돌리는 동안 가짜 SIEM 수신기(`demo/siem.js`, TCP)에 CEF 25줄, 가짜 문자 업체(`demo/sms.js`)에 10건
(받는 사람 2명 × 계정 잠금·잠긴 계정 시도·계정 대입·자동화·과다 조회 차단) 도착.

## 관제 화면 — MOCA 프레임워크

`/_guard/index.html`(로그인 `/_guard/login.html`)은 MOCA 프레임워크 화면이다 — 탭 6개: 현황 · 잠금 · OTP · 접속기록 월간 점검 · 접속기록 찾기 · 탐지·차단 기록.

- **엔진은 저장소에 두지 않는다** — 빌드할 때 MOCA 엔진(`vendor/moca`)의 js·css·images·plugins·fonts 를 jar 의 `/_guard/vendor/moca` 로 싣는다.
  엔진은 [moca-engine](https://github.com/javakorea/moca-engine)(MIT)을 받아 `mvn package -Dmoca.home=<moca-engine/vendor/moca 경로>` 로 지정한다.
  엔진이 빠지면 시험(MocaEngineBundledTest)이 빌드를 멈춘다.
- **통신** — 화면은 MOCA 규약 그대로 `/_guard/common/select.do`(queryId: selectGuardStats·Locks·OtpUsers·Events·Audit*) ·
  `/_guard/common/save.do`(updateGuardUnlock·insertGuardOtp·deleteGuardOtp)만 부른다(MocaGateController). 모르는 queryId 는 400.
- **로그인·보안** — 관리 토큰을 한 번 넣어 세션(쿠키 `GUARDSESSION`, 경로 `/_guard` — 업무 시스템 `JSESSIONID` 와 겹치지 않음)을 만든다.
  상태를 바꾸는 요청은 CSRF 토큰(쿠키 `MOCA-CSRF-TOKEN` → 헤더 `X-CSRF-TOKEN`, 엔진이 자동으로 싣는다)이 맞아야 하고, 토큰 5번 틀리면 그 IP 는 15분 막힌다.
  15분 손대지 않으면 화면을 잠그고 세션을 끝낸다. 관리 허용 대역 밖이면 무엇이든 403.
- 헤더 토큰 방식 관리 API(`/_guard/api/*`, `X-Guard-Token`)는 스크립트용으로 그대로 둔다(PDF·CSV 는 관제 세션으로도 받는다).

2026-11-06 확인(브라우저): 로그인 → 6개 탭 조회 · OTP 등록 QR 팝업 · 「고객 2번」 찾기(kim·lee) · PDF·CSV 받기 · 좁은 화면에서 탭 머리줄만 가로로 넘어감.
curl: 토큰 틀림 401 · CSRF 없는 로그인·조회 403 · 모르는 queryId 400. 화면 9개는 MOCA 화면 검사기(page-lint) 오류 0건.

## 실행

```bash
mvn package -DskipTests
GUARD_UPSTREAM=http://업무시스템:8080 GUARD_ADMIN_TOKEN=<긴 무작위 값> GUARD_SECRET_KEY=<긴 무작위 값> java -jar target/moca-guard.jar
```

| 환경변수 | 뜻 | 기본 |
|---|---|---|
| `GUARD_UPSTREAM` | 보호할 시스템 주소 | `http://127.0.0.1:9000` |
| `GUARD_PORT` | 게이트웨이 포트 | `8443` |
| `GUARD_ALLOW` | 허용 대역(쉼표) | 사설망 대역 + localhost |
| `GUARD_OTP` | 2단계 인증 켜기 | `false` |
| `GUARD_ADMIN_TOKEN` | 관제 화면·관리 API 토큰(없으면 관리 API 꺼짐) | 없음 |
| `GUARD_SECRET_KEY` | OTP 비밀값 암호화 열쇠(없으면 DB 옆 `guard.key` 생성) | 없음 |
| `GUARD_DB` | 접속 기록 DB 파일 | `data/guard.db` |
| `GUARD_SIEM_HOST` · `GUARD_SIEM_PORT` · `GUARD_SIEM_PROTOCOL` | SIEM syslog 받는 곳(비우면 꺼짐) · 포트 · udp/tcp | 없음 · 514 · udp |
| `GUARD_SMS_URL` · `GUARD_SMS_TO` | 문자 업체 API 주소 · 받는 번호(쉼표) — 둘 다 있어야 켜짐 | 없음 |
| `GUARD_ALERT_WEBHOOK` | 차단 알림 웹훅(슬랙·매터모스트·팀즈 형식 `{"text":…}`) — 같은 사건은 5분에 한 번 | 없음(꺼짐) |

로그인 요청 경로·실패 판정·기준 횟수는 `application.yml` 의 `guard.login.*` 등에서 시스템마다 맞춘다.

## 시연 — 은행 사고 재현

```bash
node demo/bank.js 19000                          # 보안 장치 없는 가짜 은행 업무 시스템
GUARD_PORT=18443 GUARD_UPSTREAM=http://127.0.0.1:19000 GUARD_ADMIN_TOKEN=demo-token GUARD_OTP=true GUARD_DB=data/demo.db java -jar target/moca-guard.jar
node demo/attack.js http://127.0.0.1:18443 demo-token
```

차단 알림까지 보려면 `node demo/webhook.js 19100` 을 띄우고 게이트웨이에 `GUARD_ALERT_WEBHOOK=http://127.0.0.1:19100/hook` 을 더한다
(2026-11-06: 계정 잠금·잠긴 계정 시도·계정 대입·자동화·과다 조회 차단 5건 수신).

2026-11-06 실행 결과: **8/8 차단** — 비밀번호 대입(6번째부터 423) · 계정 대입(429) · 자동화(61번째 요청 429) ·
OTP 없이 진입 불가 · 틀린 OTP 거절 · 과다 조회 경고(31건) · 과다 조회 차단(101번째 403).
관제 화면: `http://127.0.0.1:18443/_guard/index.html` (토큰 `demo-token`).

## 한계와 로드맵

- **접속기록의 한계** — 게이트웨이를 지나는 화면 요청만 보인다. 배치·DB 직접 조회는 남지 않으므로 DB 접근 통제와 함께 쓴다.
  응답 본문 속 여러 고객(목록 조회)은 번호를 하나씩 뽑지 않는다 — 목록 경로는 `id-params` 나 다운로드로 잡는다.
- **잠금·카운터는 메모리** — 게이트웨이 한 대 기준. 여러 대로 늘리면 Redis 등 공용 저장소로 옮긴다.
- **TLS** — 운영은 `server.ssl.*` 로 켜거나 앞단 L4/WAF 에서 종료한다.
- **OTP 등록** — 관제 화면 등록·사용자 첫 로그인 화면에 QR(서버가 그린 SVG, `io.nayuki:qrcodegen`)과 비밀값을 함께 보여 준다.
- **권한 검사 누락** — 게이트웨이는 「누가 어느 고객 번호의 주인인지」 모르므로 막지 못한다. 점검 도구로 찾아 업무 시스템에서 고친다(게이트웨이는 과다 조회로만 줄인다).
- **판매 전 인증** — 공공·금융 납품은 CC 인증·보안기능 확인서 등 인증 절차가 필요하다.
- 점검 도구의 판정은 응답 상태 코드·문구로 추정한다 — 고객 시스템마다 `login.failureStatus`·`failureBodyContains` 를 맞춰야 정확하다.
- 다음 단계
  2. 문자 업체별 설정 예(알리고·NHN Cloud 등) — 지금은 템플릿으로 맞춘다
  3. 점검 도구: 고객 로고·담당자 서명란을 넣은 PDF 표지

## 후원

MOCA는 개인이 만들고 있습니다. 도움이 되셨다면 후원으로 개발을 이어 갈 수 있게 해 주세요.

[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/javakorea)

→ <https://github.com/sponsors/javakorea>

## 라이선스

[MIT](LICENSE) © teammoca
