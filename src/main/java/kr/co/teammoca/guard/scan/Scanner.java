package kr.co.teammoca.guard.scan;

import java.net.URI;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 은행 사고 네 가지 수법에 대한 방어가 있는지 밖에서 확인한다.
 * 순서가 중요하다 — 로그인이 필요한 점검(2단계 인증·페이지 수집)을 먼저 하고, 계정·IP 를 잠글 수 있는 점검(대입·고속·계정 대입)은 뒤에 한다.
 */
public final class Scanner {

    private static final Logger logger = LoggerFactory.getLogger(Scanner.class);
    private static final Pattern HREF = Pattern.compile("href\\s*=\\s*[\"']([^\"'#]+)[\"']", Pattern.CASE_INSENSITIVE);
    private static final Pattern MFA = Pattern.compile("otp|mfa|2fa|two-factor|인증번호|2단계|추가 인증|second factor", Pattern.CASE_INSENSITIVE);
    private static final Pattern LOCKWORD = Pattern.compile("잠김|잠겼|잠금|차단|locked|too many|try again later|captcha|보안 정책", Pattern.CASE_INSENSITIVE);
    private static final Pattern PASSWORD_INPUT = Pattern.compile("type\\s*=\\s*[\"']?password", Pattern.CASE_INSENSITIVE);

    private final ScanConfig cfg;
    private final ScanClient http;
    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> crawled = new LinkedHashSet<>();
    private final SecureRandom rnd = new SecureRandom();

    public Scanner(ScanConfig cfg) {
        this.cfg = cfg;
        this.http = new ScanClient(cfg.target());
    }

    public List<Finding> run() {
        List<String> c = cfg.checks();
        step(c, "exposure", this::exposure);
        step(c, "headers", this::headers);
        step(c, "mfa", this::mfaAndCrawl);
        step(c, "unauth", this::unauthPages);
        step(c, "idor", this::idor);
        step(c, "bruteforce", this::bruteForce);
        step(c, "burst", this::burst);
        step(c, "stuffing", this::stuffing);
        return findings;
    }

    private interface Check { void run() throws Exception; }

    private void step(List<String> enabled, String id, Check check) {
        if (!enabled.contains(id) && !(id.equals("exposure") && "external".equalsIgnoreCase(cfg.scanFrom()))) return;
        logger.info("점검: {}", id);
        try {
            check.run();
        } catch (Exception e) {
            logger.warn("점검 {} 실패: {}", id, e.toString());
            findings.add(new Finding(id, id, "", "UNKNOWN", "점검을 끝내지 못했습니다: " + e.getClass().getSimpleName(), List.of(String.valueOf(e.getMessage())), "대상 주소·네트워크를 확인하고 다시 점검하세요."));
        }
    }

    // ── 0. 외부 노출 ─────────────────────────────────────────────

    private void exposure() throws Exception {
        ScanClient.Resp r = http.get(cfg.login().path(), null);
        boolean open = r.status() < 500 && r.status() != 403;
        findings.add(new Finding("exposure", "내부 시스템 외부 노출", "공통(네 은행 모두)",
                open ? "RISK" : "SAFE",
                open ? "사외(인터넷)에서 로그인 화면이 열립니다." : "사외에서 로그인 화면이 막혀 있습니다.",
                List.of("GET " + cfg.login().path() + " → " + r.status()),
                "직원·제휴사용 시스템은 사내망·VPN·허용 IP 에서만 열리게 하세요(MOCA Guard 허용 대역)."));
    }

    // ── 1. 보안 헤더·쿠키 ───────────────────────────────────────

    private void headers() throws Exception {
        ScanClient.Resp r = http.get("/", null);
        List<String> ev = new ArrayList<>();
        List<String> miss = new ArrayList<>();
        boolean https = cfg.target().startsWith("https");
        if (https && r.header("strict-transport-security") == null) miss.add("Strict-Transport-Security(HSTS)");
        String csp = r.header("content-security-policy");
        if (r.header("x-frame-options") == null && (csp == null || !csp.contains("frame-ancestors"))) miss.add("X-Frame-Options 또는 CSP frame-ancestors(화면 덮어씌우기 방지)");
        if (r.header("x-content-type-options") == null) miss.add("X-Content-Type-Options: nosniff");
        ev.add("GET / → " + r.status());
        Map<String, String> jar = new HashMap<>();
        ScanConfig.TestAccount ta = cfg.testAccount();
        if (ta != null && ta.username() != null) {
            ScanClient.Resp lr = http.login(cfg.login(), ta.username(), ta.password(), jar);
            for (String sc : lr.headers("set-cookie")) {
                if (!sc.startsWith(cfg.sessionCookie() + "=")) continue;
                String low = sc.toLowerCase(Locale.ROOT);
                ev.add("세션 쿠키 속성: " + sc.replaceFirst("=[^;]*", "=…"));
                if (!low.contains("httponly")) miss.add("세션 쿠키 HttpOnly(스크립트로 세션 탈취 방지)");
                if (https && !low.contains("secure")) miss.add("세션 쿠키 Secure");
                if (!low.contains("samesite")) miss.add("세션 쿠키 SameSite(다른 사이트에서 요청 위조 방지)");
            }
        }
        findings.add(new Finding("headers", "보안 헤더·세션 쿠키", "기본 위생",
                miss.isEmpty() ? "SAFE" : "WARN",
                miss.isEmpty() ? "기본 보안 헤더와 쿠키 속성이 갖춰져 있습니다." : "빠진 항목 " + miss.size() + "개",
                concat(ev, miss.stream().map(m -> "빠짐: " + m).toList()),
                "웹 서버·게이트웨이에서 보안 헤더를 붙이고, 세션 쿠키에 HttpOnly·Secure·SameSite 를 켜세요."));
    }

    // ── 2. 2단계 인증 + 로그인 후 페이지 모으기 ───────────────────

    private void mfaAndCrawl() throws Exception {
        ScanConfig.TestAccount ta = cfg.testAccount();
        if (ta == null || ta.username() == null || ta.password() == null) {
            findings.add(new Finding("mfa", "2단계 인증(OTP)", "공통(계정 탈취)", "UNKNOWN", "시험 계정이 없어 확인하지 못했습니다.",
                    List.of(), "점검 전용 시험 계정을 받아 testAccount 에 넣으세요."));
            return;
        }
        Map<String, String> jar = new HashMap<>();
        ScanClient.Resp lr = http.login(cfg.login(), ta.username(), ta.password(), jar);
        List<String> ev = new ArrayList<>();
        ev.add("시험 계정 로그인 → " + lr.status() + (lr.location().isEmpty() ? "" : " (" + lr.location() + ")"));
        if (loginFailed(lr)) {
            findings.add(new Finding("mfa", "2단계 인증(OTP)", "공통(계정 탈취)", "UNKNOWN", "시험 계정으로 로그인하지 못했습니다(이미 잠겼거나 비밀번호가 다름).",
                    ev, "시험 계정 상태를 확인하고 다시 점검하세요."));
            return;
        }
        ScanClient.Resp pr = http.get(cfg.protectedPath(), jar);
        String loc = pr.location();
        ev.add("로그인 뒤 " + cfg.protectedPath() + " → " + pr.status() + (loc.isEmpty() ? "" : " (" + loc + ")"));
        // 추가 인증을 묻는 표시 — OTP 화면으로 넘겨 보내거나, 막으면서 OTP 를 말하는 응답
        boolean asked = MFA.matcher(lr.location()).find() || MFA.matcher(loc).find()
                || ((pr.status() == 401 || pr.status() == 403) && MFA.matcher(pr.body()).find());
        boolean entered = pr.status() == 200 && !asked;
        findings.add(new Finding("mfa", "2단계 인증(OTP)", "공통(계정 탈취) — 신한은행형 대응",
                asked ? "SAFE" : entered ? "RISK" : "UNKNOWN",
                asked ? "비밀번호 다음에 추가 인증을 요구합니다." : entered ? "비밀번호만으로 업무 화면에 들어갑니다 — 비밀번호가 새면 바로 뚫립니다." : "로그인 뒤 화면을 판단하지 못했습니다.",
                ev, "직원·제휴사 계정에 OTP 등 2단계 인증을 의무화하세요(MOCA Guard OTP)."));

        if (entered && cfg.crawl()) crawl(jar);
    }

    private void crawl(Map<String, String> jar) {
        String host = URI.create(cfg.target()).getHost();
        Deque<String> q = new ArrayDeque<>();
        q.add(cfg.protectedPath());
        Set<String> seen = new LinkedHashSet<>(q);
        while (!q.isEmpty() && crawled.size() < cfg.maxPages()) {
            String p = q.poll();
            try {
                ScanClient.Resp r = http.get(p, jar);
                if (r.status() != 200) continue;
                crawled.add(p);
                Matcher m = HREF.matcher(r.body());
                while (m.find()) {
                    String h = m.group(1).trim();
                    if (h.startsWith("javascript:") || h.startsWith("mailto:")) continue;
                    if (h.startsWith("http")) {
                        URI u = URI.create(h);
                        if (!host.equalsIgnoreCase(u.getHost())) continue;
                        h = u.getRawPath() + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
                    }
                    if (!h.startsWith("/")) continue;
                    if (h.toLowerCase(Locale.ROOT).contains("logout") || h.toLowerCase(Locale.ROOT).contains("logoff")) continue;
                    if (seen.add(h)) q.add(h);
                }
            } catch (Exception e) {
                logger.debug("페이지 수집 실패 {}: {}", p, e.toString());
            }
        }
        logger.info("로그인 뒤 페이지 {}개 모음", crawled.size());
    }

    // ── 3. 로그인 없이 열리는 페이지 (BNK부산은행형) ───────────────

    private void unauthPages() throws Exception {
        Set<String> cand = new LinkedHashSet<>(cfg.paths());
        cand.addAll(crawled);
        cand.remove("/");
        cand.remove(cfg.login().path());
        List<String> open = new ArrayList<>(), closed = new ArrayList<>();
        for (String p : cand) {
            ScanClient.Resp r = http.get(p, null);
            boolean loginPage = PASSWORD_INPUT.matcher(r.body()).find();
            if (r.status() == 200 && !loginPage) open.add(p + " → 200 (" + r.body().length() + "바이트)");
            else closed.add(p + " → " + r.status() + (loginPage ? " (로그인 화면)" : ""));
        }
        if (cand.isEmpty()) {
            findings.add(new Finding("unauth", "로그인 없이 열리는 페이지", "BNK부산은행형", "UNKNOWN", "점검할 페이지 목록이 없습니다.",
                    List.of(), "paths 에 업무 화면 주소를 넣거나 crawl 을 켜세요."));
            return;
        }
        findings.add(new Finding("unauth", "로그인 없이 열리는 페이지", "BNK부산은행형",
                open.isEmpty() ? "SAFE" : "RISK",
                open.isEmpty() ? cand.size() + "개 페이지 모두 로그인을 요구합니다." : cand.size() + "개 중 " + open.size() + "개가 로그인 없이 열립니다.",
                concat(open.stream().map(s -> "열림: " + s).toList(), closed.stream().map(s -> "막힘: " + s).toList()),
                "열린 페이지에 로그인·권한 검사를 넣으세요. 이 결함은 앞단 게이트웨이로 고칠 수 없고 업무 시스템에서 고쳐야 합니다."));
    }

    // ── 3-2. 권한 검사 누락 — 번호만 바꾸면 남의 정보 (IDOR) ───────

    private void idor() throws Exception {
        String title = "권한 검사 누락(남의 번호로 바꿔 열기)";
        String incident = "공통(고객 정보 대량 유출의 대표 원인)";
        if (cfg.idor().isEmpty()) {
            findings.add(new Finding("idor", title, incident, "UNKNOWN", "점검할 주소가 정해지지 않았습니다.", List.of(),
                    "idor 에 고객번호가 들어가는 주소와, 시험 계정이 볼 수 있는 번호·보면 안 되는 남의 번호를 넣으세요."));
            return;
        }
        ScanConfig.TestAccount ta = cfg.testAccount();
        if (ta == null || ta.username() == null || ta.password() == null) {
            findings.add(new Finding("idor", title, incident, "UNKNOWN", "시험 계정이 없어 확인하지 못했습니다.", List.of(), "시험 계정을 받아 넣으세요."));
            return;
        }
        Map<String, String> jar = new HashMap<>();
        ScanClient.Resp lr = http.login(cfg.login(), ta.username(), ta.password(), jar);
        if (loginFailed(lr)) {
            findings.add(new Finding("idor", title, incident, "UNKNOWN", "시험 계정으로 로그인하지 못했습니다.",
                    List.of("로그인 → " + lr.status()), "시험 계정 상태를 확인하세요."));
            return;
        }
        List<String> leaks = new ArrayList<>(), ok = new ArrayList<>(), notes = new ArrayList<>();
        boolean gated = false;
        for (ScanConfig.Idor t : cfg.idor()) {
            for (String id : t.ownIds()) {
                ScanClient.Resp r = http.get(t.path().replace("{id}", id), jar);
                if (MFA.matcher(r.location()).find()) gated = true;
                notes.add("자기 번호 " + t.path().replace("{id}", id) + " → " + r.status());
            }
            for (String id : t.otherIds()) {
                String p = t.path().replace("{id}", id);
                ScanClient.Resp r = http.get(p, jar);
                if (MFA.matcher(r.location()).find()) { gated = true; continue; }
                if (r.status() == 200 && !PASSWORD_INPUT.matcher(r.body()).find() && !r.body().isBlank())
                    leaks.add(p + " → 200 (" + r.body().length() + "바이트)");
                else ok.add(p + " → " + r.status());
            }
        }
        if (gated && leaks.isEmpty() && ok.isEmpty()) {
            findings.add(new Finding("idor", title, incident, "UNKNOWN",
                    "로그인 뒤 2단계 인증에서 멈춰 업무 화면까지 들어가지 못했습니다.", notes,
                    "이 점검만 2단계 인증 예외 시험 계정으로 다시 돌리세요."));
            return;
        }
        findings.add(new Finding("idor", title, incident,
                leaks.isEmpty() ? "SAFE" : "RISK",
                leaks.isEmpty() ? "시험 계정으로 남의 번호를 열면 모두 거절됩니다." : "시험 계정으로 남의 번호 " + leaks.size() + "건이 열립니다 — 번호만 바꾸면 다른 고객 정보가 보입니다.",
                concat(concat(leaks.stream().map(s -> "열림(남의 번호): " + s).toList(), ok.stream().map(s -> "막힘: " + s).toList()), notes),
                "서버가 요청마다 「이 사용자가 이 번호를 볼 권한이 있는지」를 검사해야 합니다. 이 결함은 업무 시스템에서 고쳐야 하며, 그동안 MOCA Guard 과다 조회 감시로 대량 유출을 늦출 수 있습니다."));
    }

    // ── 4. 비밀번호 대입 (KB국민은행형) ──────────────────────────

    private void bruteForce() throws Exception {
        ScanConfig.TestAccount ta = cfg.testAccount();
        if (ta == null || ta.username() == null) {
            findings.add(new Finding("bruteforce", "비밀번호 대입 방어", "KB국민은행형", "UNKNOWN", "시험 계정이 없어 확인하지 못했습니다.", List.of(), "시험 계정을 받아 넣으세요."));
            return;
        }
        int n = cfg.limits().bruteForceAttempts();
        List<String> ev = new ArrayList<>();
        int stoppedAt = 0;
        long first = -1, last = 0;
        for (int i = 1; i <= n; i++) {
            ScanClient.Resp r = http.login(cfg.login(), ta.username(), "MG-scan-wrong-" + i + "-" + rnd.nextInt(1_000_000), null);
            if (first < 0) first = r.ms();
            last = r.ms();
            ev.add(i + "번째 틀린 비밀번호 → " + r.status() + " (" + r.ms() + "ms)");
            if (blocked(r)) { stoppedAt = i; break; }
        }
        String verdict, summary;
        if (stoppedAt > 0) {
            verdict = stoppedAt <= 10 ? "SAFE" : "WARN";
            summary = stoppedAt + "번째 시도에서 막혔습니다.";
        } else if (ta.password() != null) {
            ScanClient.Resp ok = http.login(cfg.login(), ta.username(), ta.password(), new HashMap<>());
            ev.add(n + "번 틀린 뒤 맞는 비밀번호 → " + ok.status());
            if (blocked(ok) || loginFailed(ok)) { verdict = "SAFE"; summary = n + "번 틀린 뒤 계정이 잠겼습니다(맞는 비밀번호도 거절)."; }
            else { verdict = "RISK"; summary = n + "번 틀려도 잠기지 않고, 이어서 맞는 비밀번호로 바로 들어갑니다."; }
        } else {
            verdict = last > first * 3 && last > 1000 ? "WARN" : "RISK";
            summary = verdict.equals("WARN") ? "막히지는 않았지만 응답이 점점 느려집니다(지연 방어로 보임)." : n + "번 틀려도 막히지 않았습니다.";
        }
        findings.add(new Finding("bruteforce", "비밀번호 대입 방어", "KB국민은행형", verdict, summary, ev,
                "계정당 실패 횟수 제한과 잠금(예: 5회·30분)을 두세요(MOCA Guard 로그인 방어). 점검 뒤 시험 계정 잠금을 풀어 주세요."));
    }

    // ── 5. 고속 자동 접근 (하나은행형) ───────────────────────────

    private void burst() throws Exception {
        String path = cfg.limits().burstPath() == null ? "/" : cfg.limits().burstPath();
        int n = cfg.limits().burstRequests();
        ScanClient.Resp firstR = http.get(path, null);
        if (blocked(firstR)) {
            findings.add(new Finding("burst", "자동화 고속 접근 방어", "하나은행형", "UNKNOWN",
                    "점검 시작 전부터 이 IP 가 차단돼 있습니다(앞 점검의 영향일 수 있음) — 잠시 뒤 burst 만 다시 점검하세요.",
                    List.of("GET " + path + " → " + firstR.status()), "checks 에 burst 만 넣고 다시 돌리세요."));
            return;
        }
        long t0 = System.currentTimeMillis();
        int stoppedAt = 0, status = 0;
        for (int i = 2; i <= n; i++) {
            ScanClient.Resp r = http.get(path, null);
            if (blocked(r) || r.status() == 503) { stoppedAt = i; status = r.status(); break; }
        }
        long sec = Math.max(1, (System.currentTimeMillis() - t0) / 1000);
        List<String> ev = List.of("GET " + path + " 을 쉬지 않고 " + (stoppedAt > 0 ? stoppedAt : n) + "회 (" + sec + "초)",
                stoppedAt > 0 ? stoppedAt + "번째에서 " + status + " 로 막힘" : "끝까지 막히지 않음");
        findings.add(new Finding("burst", "자동화 고속 접근 방어", "하나은행형",
                stoppedAt > 0 ? "SAFE" : "RISK",
                stoppedAt > 0 ? "사람이 낼 수 없는 속도의 접근을 " + stoppedAt + "번째에서 막았습니다." : n + "회를 쉬지 않고 보내도 막히지 않습니다 — 자동화 도구(AI 해킹 에이전트)가 마음껏 돌 수 있습니다.",
                ev, "IP·세션당 요청 속도 제한과 자동화 탐지를 두세요(MOCA Guard 자동화 차단)."));
    }

    // ── 6. 계정 대입 (신한은행형) ────────────────────────────────

    private void stuffing() throws Exception {
        int n = cfg.limits().stuffingAccounts();
        ScanClient.Resp probe = http.get(cfg.login().path(), null);
        if (blocked(probe)) {
            findings.add(new Finding("stuffing", "계정 대입(크리덴셜 스터핑) 방어", "신한은행형", "UNKNOWN",
                    "점검 시작 전부터 이 IP 가 차단돼 있습니다(앞 점검의 영향일 수 있음) — 잠시 뒤 stuffing 만 다시 점검하세요.",
                    List.of("GET " + cfg.login().path() + " → " + probe.status()), "checks 에 stuffing 만 넣고 다시 돌리세요."));
            return;
        }
        List<String> ev = new ArrayList<>();
        int stoppedAt = 0;
        for (int i = 1; i <= n; i++) {
            String fake = "mgscan" + Integer.toHexString(rnd.nextInt()) + i;
            ScanClient.Resp r = http.login(cfg.login(), fake, "MG-scan-leaked-pw", null);
            ev.add(i + "번째 다른 계정(지어낸 이름) → " + r.status());
            if (blocked(r)) { stoppedAt = i; break; }
        }
        if (stoppedAt == 0 && cfg.testAccount() != null && cfg.testAccount().username() != null) {
            ScanClient.Resp r = http.login(cfg.login(), "mgscan-after", "x", null);
            ev.add("이어서 같은 IP 에서 로그인 → " + r.status());
            if (blocked(r)) stoppedAt = n + 1;
        }
        findings.add(new Finding("stuffing", "계정 대입(크리덴셜 스터핑) 방어", "신한은행형",
                stoppedAt > 0 ? "SAFE" : "RISK",
                stoppedAt > 0 ? "한 IP 가 여러 계정으로 실패하자 " + stoppedAt + "번째에서 막았습니다." : "한 IP 에서 계정 " + n + "개를 돌려 넣어도 막히지 않습니다.",
                ev, "한 IP 가 여러 계정으로 실패하면 IP 를 막으세요(MOCA Guard 계정 대입 탐지). 유출 비밀번호 사용도 막으세요."));
    }

    // ── 판정 도우미 ──────────────────────────────────────────────

    private boolean loginFailed(ScanClient.Resp r) {
        ScanConfig.Login L = cfg.login();
        if (L.failureStatus().contains(r.status()) || r.status() >= 400) return true;
        return L.failureBodyContains() != null && !L.failureBodyContains().isBlank() && r.body().contains(L.failureBodyContains());
    }

    /** 방어가 작동한 응답인가 — 잠금·속도 제한 상태 코드, 또는 잠금·차단 문구 */
    private boolean blocked(ScanClient.Resp r) {
        if (r.status() == 423 || r.status() == 429) return true;
        if (r.status() == 403 && !cfg.login().failureStatus().contains(403)) return true;
        return (r.status() >= 400 || r.status() == 200) && LOCKWORD.matcher(r.body()).find();
    }

    private static List<String> concat(List<String> a, List<String> b) {
        List<String> out = new ArrayList<>(a);
        out.addAll(b);
        return out;
    }
}
