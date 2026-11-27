package kr.co.teammoca.guard.web;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.time.YearMonth;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import kr.co.teammoca.guard.config.GuardProperties;
import kr.co.teammoca.guard.core.GuardEngine;
import kr.co.teammoca.guard.core.LockBook;
import kr.co.teammoca.guard.net.IpRules;
import kr.co.teammoca.guard.otp.QrSvg;
import kr.co.teammoca.guard.otp.SecretBox;
import kr.co.teammoca.guard.otp.Totp;
import kr.co.teammoca.guard.store.AuditLog;
import kr.co.teammoca.guard.store.GuardStore;

/**
 * MOCA 관제 화면(/_guard/index.html)의 서버 창구 — MOCA 화면 통신 규약을 그대로 받는다.
 *   조회 POST /_guard/common/select.do  {queryId:"a,b", body} → {result, body:{a:[…], b:[…]}}
 *   저장 POST /_guard/common/save.do    {insertQueryId|updateQueryId|deleteQueryId, list} → {result, savedList}
 * 로그인은 관리 토큰을 한 번 넣어 세션(GUARDSESSION — 업무 시스템 쿠키와 이름이 다르다)을 만들고, 그 뒤는 세션으로 연다.
 * 상태를 바꾸는 요청은 CSRF 토큰(쿠키 MOCA-CSRF-TOKEN → 헤더 X-CSRF-TOKEN, 엔진이 자동으로 싣는다)이 맞아야 한다.
 * 관리 허용 대역(guard.admin.allow) 밖이면 무엇이든 403.
 */
@RestController
public class MocaGateController {

    public static final String ADMIN = "GUARD_ADMIN";
    private static final String CSRF = "GUARD_CSRF";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RND = new SecureRandom();

    private final GuardProperties props;
    private final GuardEngine engine;
    private final GuardStore store;
    private final AuditLog audit;
    private final SecretBox box;
    /** IP 별 관리 토큰 실패 — 15분에 5번 틀리면 그 IP 의 로그인을 막는다 */
    private final Map<String, long[]> loginFails = new ConcurrentHashMap<>();

    public MocaGateController(GuardProperties props, GuardEngine engine, GuardStore store, AuditLog audit, SecretBox box) {
        this.props = props;
        this.engine = engine;
        this.store = store;
        this.audit = audit;
        this.box = box;
    }

    /** 프로젝트 MOCA 설정 — 셸·로그인 화면이 엔진보다 먼저 싣는다. 이때 세션과 CSRF 쿠키를 만든다 */
    @GetMapping(value = "/_guard/js/moca_config.js", produces = "application/javascript;charset=UTF-8")
    public String mocaConfig(HttpServletRequest req, HttpServletResponse res) throws Exception {
        HttpSession s = req.getSession(true);
        String t = (String) s.getAttribute(CSRF);
        if (t == null) {
            byte[] b = new byte[24];
            RND.nextBytes(b);
            t = HexFormat.of().formatHex(b);
            s.setAttribute(CSRF, t);
        }
        res.addHeader("Set-Cookie", "MOCA-CSRF-TOKEN=" + t + "; Path=/_guard; SameSite=Strict" + (req.isSecure() ? "; Secure" : ""));
        res.setHeader("Cache-Control", "no-store");
        String lic = System.getenv("GUARD_MOCA_LICENSE");
        Map<String, Object> cfg = new LinkedHashMap<>();
        cfg.put("componentSize", Map.of());
        cfg.put("calendarDateRange", Map.of());
        cfg.put("wireframeBtn", "hide");
        cfg.put("pageInfoBtn", "hide");
        cfg.put("loginUrl", "/_guard/login.html");
        cfg.put("idleLock", Map.of("use", "true", "minutes", 15, "logoutUrl", "/_guard/auth/logout.do")); // 관제 화면을 열어 둔 채 자리를 비우면 잠그고 세션을 끝낸다
        cfg.put("api", Map.of("select", "/_guard/common/select.do", "save", "/_guard/common/save.do"));
        if (lic != null && !lic.isBlank()) cfg.put("license", lic.trim());
        return "/* MOCA Guard 관제 — MOCA 설정(서버가 만든다: 라이선스는 환경변수 GUARD_MOCA_LICENSE) */\nvar mconfig = " + JSON.writeValueAsString(cfg) + ";\n";
    }

    @PostMapping("/_guard/auth/session.do")
    public ResponseEntity<?> session(HttpServletRequest req) {
        if (!net(req)) return deny();
        HttpSession s = req.getSession(false);
        boolean in = s != null && Boolean.TRUE.equals(s.getAttribute(ADMIN));
        return ResponseEntity.ok(Map.of("result", in ? "Y" : "N", "upstream", in ? props.upstream() : ""));
    }

    @PostMapping("/_guard/auth/login.do")
    public ResponseEntity<?> login(HttpServletRequest req, @RequestBody Map<String, Object> body) {
        if (!net(req)) return deny();
        if (!csrfOk(req)) return ResponseEntity.status(403).body(Map.of("result", "FAIL", "error", "보안 토큰이 맞지 않습니다 — 새로고침하세요"));
        String ip = ip(req);
        long now = System.currentTimeMillis();
        long[] f = loginFails.get(ip);
        if (f != null && now - f[1] > 15 * 60_000L) { loginFails.remove(ip); f = null; }
        if (f != null && f[0] >= 5)
            return fail(HttpStatus.TOO_MANY_REQUESTS, "관리 토큰을 5번 틀려 15분 동안 로그인할 수 없습니다");
        String expected = expectedToken();
        if (expected == null) return fail(HttpStatus.FORBIDDEN, "관리 토큰이 설정되지 않아 관제 화면이 꺼져 있습니다 (GUARD_ADMIN_TOKEN)");
        String given = String.valueOf(body.getOrDefault("TOKEN", "")).trim();
        if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8))) {
            long[] nf = loginFails.merge(ip, new long[] { 1, now }, (a, b) -> new long[] { a[0] + 1, a[1] });
            store.event("ADMIN_DENY", "WARN", ip, null, null, "/_guard/auth/login.do", "관제 로그인 토큰 불일치 " + nf[0] + "회");
            return fail(HttpStatus.UNAUTHORIZED, "관리 토큰이 맞지 않습니다");
        }
        loginFails.remove(ip);
        req.changeSessionId(); // 로그인 전 세션 번호를 그대로 쓰지 않는다(세션 고정 방지)
        req.getSession().setAttribute(ADMIN, Boolean.TRUE);
        store.event("ADMIN_LOGIN", "INFO", ip, null, null, "/_guard/auth/login.do", "관제 화면 로그인");
        return ResponseEntity.ok(Map.of("result", "SUCCESS"));
    }

    @PostMapping("/_guard/auth/logout.do")
    public ResponseEntity<?> logout(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        if (s != null) s.invalidate();
        return ResponseEntity.ok(Map.of("result", "SUCCESS"));
    }

    // ── 조회 ─────────────────────────────────────────────────────

    @PostMapping("/_guard/common/select.do")
    public ResponseEntity<?> select(HttpServletRequest req, @RequestBody Map<String, Object> in) {
        ResponseEntity<?> denied = gate(req);
        if (denied != null) return denied;
        String[] ids = String.valueOf(in.getOrDefault("queryId", "")).split(",");
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Map<String, Object>> reports = new LinkedHashMap<>(); // 같은 달 점검을 한 요청에서 여러 표로 나눠 받으므로 한 번만 계산
        for (String raw : ids) {
            String id = raw.trim();
            Map<String, Object> b = bodyFor(in.get("body"), id, ids.length);
            List<?> rows = switch (id) {
                case "selectGuardStats" -> List.of(stats());
                case "selectGuardTodayCounts" -> named(store.todayCounts());
                case "selectGuardLocks" -> locks();
                case "selectGuardOtpUsers" -> store.otpUsers();
                case "selectGuardEvents" -> named(store.events(clamp(num(b.get("LIMIT"), 300), 1, 2000), str(b.get("LEVEL"))));
                case "selectGuardAuditSummary", "selectGuardAuditMass", "selectGuardAuditOffHours", "selectGuardAuditDownloads", "selectGuardAuditPerUser" ->
                        auditPart(id, reports.computeIfAbsent(str(b.get("MONTH")), m -> report(req, m)));
                case "selectGuardAuditSearch" -> auditSearch(req, b);
                default -> null;
            };
            if (rows == null) return fail(HttpStatus.BAD_REQUEST, "모르는 조회입니다: " + id);
            out.put(id, rows);
        }
        return ResponseEntity.ok(Map.of("result", "SUCCESS", "body", out));
    }

    private static List<Map<String, Object>> named(List<Map<String, Object>> rows) {
        for (Map<String, Object> r : rows) r.put("TYPE_NAME", kr.co.teammoca.guard.store.EventNames.orType(String.valueOf(r.get("TYPE"))));
        return rows;
    }

    private Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        long block = 0, warn = 0;
        for (Map<String, Object> t : store.todayCounts()) {
            long n = ((Number) t.get("CNT")).longValue();
            if ("BLOCK".equals(t.get("LEVEL"))) block += n;
            else if ("WARN".equals(t.get("LEVEL"))) warn += n;
        }
        m.put("UPSTREAM", props.upstream());
        m.put("OTP", props.otp().enabled() ? "사용" : "꺼짐");
        m.put("AUDIT", audit.active() ? "기록 중" : "꺼짐");
        m.put("BLOCK_CNT", block);
        m.put("WARN_CNT", warn);
        m.put("LOCK_CNT", engine.locks(System.currentTimeMillis()).size());
        m.put("OTP_USERS", store.otpUsers().size());
        return m;
    }

    private List<Map<String, Object>> locks() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (LockBook.Lock l : engine.locks(System.currentTimeMillis())) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("LOCK_KEY", l.key());
            m.put("REASON", l.reason());
            m.put("UNTIL", java.time.LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(l.until()), java.time.ZoneId.systemDefault())
                    .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
            out.add(m);
        }
        return out;
    }

    private Map<String, Object> report(HttpServletRequest req, String month) {
        YearMonth m = month.isBlank() ? YearMonth.now() : YearMonth.parse(month.length() == 6 ? month.substring(0, 4) + "-" + month.substring(4) : month);
        store.event("AUDIT_REPORT", "INFO", ip(req), null, null, "/_guard/common/select.do", "월간 점검 " + m);
        return audit.report(m);
    }

    @SuppressWarnings("unchecked")
    private static List<?> auditPart(String id, Map<String, Object> r) {
        return switch (id) {
            case "selectGuardAuditSummary" -> {
                Map<String, Object> ig = (Map<String, Object>) r.get("integrity");
                Map<String, Object> s = new LinkedHashMap<>();
                s.put("MONTH", r.get("month"));
                s.put("TOTAL", r.get("total"));
                s.put("SUBJECTS", r.get("subjects"));
                s.put("MASS_CNT", ((List<?>) r.get("mass")).size());
                s.put("OFF_CNT", ((List<?>) r.get("offHours")).size());
                s.put("DL_CNT", ((List<?>) r.get("downloads")).size());
                s.put("NO_USER", r.get("noUser"));
                s.put("WORK_HOURS", r.get("workHours"));
                s.put("MASS_DISTINCT", r.get("massDistinct"));
                s.put("INTEGRITY", (Boolean.TRUE.equals(ig.get("ok")) ? "이상 없음 — " : "위·변조 의심 — ") + ig.get("msg"));
                s.put("LAST_HASH", ig.get("lastHash") == null ? "" : ig.get("lastHash"));
                yield List.of(s);
            }
            case "selectGuardAuditMass" -> (List<?>) r.get("mass");
            case "selectGuardAuditOffHours" -> (List<?>) r.get("offHours");
            case "selectGuardAuditDownloads" -> (List<?>) r.get("downloads");
            default -> (List<?>) r.get("perUser");
        };
    }

    private List<?> auditSearch(HttpServletRequest req, Map<String, Object> b) {
        String user = str(b.get("USERNAME")), subj = str(b.get("SUBJECT")), from = date(str(b.get("FROM"))), to = date(str(b.get("TO")));
        store.event("AUDIT_VIEW", "INFO", ip(req), null, null, "/_guard/common/select.do",
                "접속기록 찾기 user=" + user + " subject=" + subj + " " + from + "~" + to); // 기록을 본 것도 기록
        return audit.search(user, subj, from, to, 500);
    }

    // ── 저장 ─────────────────────────────────────────────────────

    @PostMapping("/_guard/common/save.do")
    public ResponseEntity<?> save(HttpServletRequest req, @RequestBody Map<String, Object> in) {
        ResponseEntity<?> denied = gate(req);
        if (denied != null) return denied;
        List<Map<String, Object>> rows = rows(in.get("list"));
        String id = firstNonBlank(str(in.get("insertQueryId")), str(in.get("updateQueryId")), str(in.get("deleteQueryId")));
        List<Map<String, Object>> saved = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            switch (id) {
                case "updateGuardUnlock" -> {
                    if (!engine.unlock(str(r.get("LOCK_KEY")), ip(req))) return fail(HttpStatus.CONFLICT, "이미 풀렸거나 없는 잠금입니다: " + r.get("LOCK_KEY"));
                }
                case "insertGuardOtp" -> {
                    String user = str(r.get("USERNAME")).trim();
                    if (user.isEmpty()) return fail(HttpStatus.BAD_REQUEST, "사용자 아이디를 넣으세요");
                    String secret = Totp.newSecret();
                    store.saveOtp(user, box.seal(secret), true);
                    store.event("OTP_ENROLL", "INFO", ip(req), user, null, "/_guard/common/save.do", "관리자가 OTP 등록");
                    String uri = Totp.otpauthUri(props.otp().issuer(), user, secret);
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("USERNAME", user);
                    m.put("SECRET", secret.replaceAll("(.{4})", "$1 ").trim());
                    m.put("URI", uri);
                    m.put("QR_SVG", QrSvg.of(uri));
                    saved.add(m);
                }
                case "deleteGuardOtp" -> {
                    String user = str(r.get("USERNAME"));
                    if (store.deleteOtp(user)) store.event("OTP_DELETE", "INFO", ip(req), user, null, "/_guard/common/save.do", "관리자가 OTP 삭제");
                }
                default -> {
                    return fail(HttpStatus.BAD_REQUEST, "모르는 저장입니다: " + id);
                }
            }
        }
        return ResponseEntity.ok(Map.of("result", "SUCCESS", "savedList", saved));
    }

    // ── 문지기 ───────────────────────────────────────────────────

    /** 관리 대역 · 로그인 세션 · CSRF — 셋 다 맞아야 연다 */
    private ResponseEntity<?> gate(HttpServletRequest req) {
        if (!net(req)) return deny();
        HttpSession s = req.getSession(false);
        if (s == null || !Boolean.TRUE.equals(s.getAttribute(ADMIN))) return ResponseEntity.status(401).body(Map.of("result", "FAIL", "error", "로그인이 필요합니다"));
        if (!csrfOk(req)) return ResponseEntity.status(403).body(Map.of("result", "FAIL", "error", "보안 토큰이 맞지 않습니다"));
        return null;
    }

    static boolean isAdminSession(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        return s != null && Boolean.TRUE.equals(s.getAttribute(ADMIN));
    }

    private boolean csrfOk(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        String want = s == null ? null : (String) s.getAttribute(CSRF);
        String got = req.getHeader("X-CSRF-TOKEN");
        return want != null && got != null && MessageDigest.isEqual(want.getBytes(StandardCharsets.UTF_8), got.getBytes(StandardCharsets.UTF_8));
    }

    private boolean net(HttpServletRequest req) {
        return engine.adminAllows(ip(req));
    }

    private ResponseEntity<?> deny() {
        return ResponseEntity.status(403).body(Map.of("result", "FAIL", "error", "관리 허용 대역 밖입니다"));
    }

    private static ResponseEntity<?> fail(HttpStatus st, String msg) {
        return ResponseEntity.status(st).body(Map.of("result", "FAIL", "error", msg));
    }

    private String expectedToken() {
        String env = System.getenv("GUARD_ADMIN_TOKEN");
        if (env != null && !env.isBlank()) return env.trim();
        String t = props.admin().token();
        return t == null || t.isBlank() ? null : t.trim();
    }

    private String ip(HttpServletRequest req) {
        return IpRules.clientIp(req, props.network().trustForwarded());
    }

    /** 여러 쿼리면 body 는 {queryId: {...}}, 하나면 body 그대로 */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> bodyFor(Object body, String id, int n) {
        if (!(body instanceof Map<?, ?> m)) return Map.of();
        if (n > 1 && m.get(id) instanceof Map<?, ?> sub) return (Map<String, Object>) sub;
        return (Map<String, Object>) m;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Object list) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (list instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
        else if (list instanceof List<?> l) for (Object o : l) if (o instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
        return out;
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    /** yyyyMMdd → yyyy-MM-dd (화면 달력 값) */
    private static String date(String s) {
        return s.matches("\\d{8}") ? s.substring(0, 4) + "-" + s.substring(4, 6) + "-" + s.substring(6) : s;
    }

    private static int num(Object o, int def) {
        try { return Integer.parseInt(String.valueOf(o).trim()); } catch (Exception e) { return def; }
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static String firstNonBlank(String... v) {
        for (String s : v) if (s != null && !s.isBlank()) return s.trim();
        return "";
    }
}
