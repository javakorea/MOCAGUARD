package kr.co.teammoca.guard.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.YearMonth;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kr.co.teammoca.guard.config.GuardProperties;
import kr.co.teammoca.guard.core.GuardEngine;
import kr.co.teammoca.guard.net.IpRules;
import kr.co.teammoca.guard.otp.QrSvg;
import kr.co.teammoca.guard.otp.SecretBox;
import kr.co.teammoca.guard.otp.Totp;
import kr.co.teammoca.guard.pdf.PdfCanvas;
import kr.co.teammoca.guard.store.AlertNotifier;
import kr.co.teammoca.guard.store.AuditLog;
import kr.co.teammoca.guard.store.AuditPdf;
import kr.co.teammoca.guard.store.GuardStore;

/**
 * 관리 API(/_guard/api/*) — 관리 화면(/_guard/index.html)이 부른다.
 * 관리 토큰(guard.admin.token 또는 환경변수 GUARD_ADMIN_TOKEN)과 관리 허용 대역이 둘 다 맞아야 열린다. 토큰이 없으면 꺼져 있다.
 */
@RestController
public class AdminController {

    private final GuardProperties props;
    private final GuardEngine engine;
    private final GuardStore store;
    private final SecretBox box;
    private final AuditLog audit;
    private final AlertNotifier alerts;

    public AdminController(GuardProperties props, GuardEngine engine, GuardStore store, SecretBox box, AuditLog audit, AlertNotifier alerts) {
        this.alerts = alerts;
        this.props = props;
        this.engine = engine;
        this.store = store;
        this.box = box;
        this.audit = audit;
    }

    @GetMapping("/_guard/api/stats")
    public ResponseEntity<?> stats(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("today", store.todayCounts());
        out.put("locks", engine.locks(System.currentTimeMillis()).size());
        out.put("otpUsers", store.otpUsers().size());
        out.put("upstream", props.upstream());
        out.put("otpEnabled", props.otp().enabled());
        out.put("policy", Map.of(
                "login", props.login(), "rate", props.rate(), "sensitive", props.sensitive(),
                "networkAllow", props.network().allow()));
        return ResponseEntity.ok(out);
    }

    @GetMapping("/_guard/api/events")
    public ResponseEntity<?> events(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestParam(defaultValue = "200") int limit, @RequestParam(required = false) String level) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        return ResponseEntity.ok(store.events(Math.min(Math.max(limit, 1), 2000), level));
    }

    @GetMapping("/_guard/api/locks")
    public ResponseEntity<?> locks(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        return ResponseEntity.ok(engine.locks(System.currentTimeMillis()));
    }

    @PostMapping("/_guard/api/unlock")
    public ResponseEntity<?> unlock(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestBody Map<String, String> body) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        boolean ok = engine.unlock(String.valueOf(body.get("key")), ip(req));
        return ResponseEntity.ok(Map.of("ok", ok));
    }

    @GetMapping("/_guard/api/otp")
    public ResponseEntity<?> otpUsers(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        return ResponseEntity.ok(store.otpUsers());
    }

    /** 관리자가 사용자 OTP 를 등록 — 비밀값은 이 응답에서 한 번만 보여 준다(사용자에게 전달 후 화면을 닫는다) */
    @PostMapping("/_guard/api/otp/enroll")
    public ResponseEntity<?> enroll(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestBody Map<String, String> body) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        String user = String.valueOf(body.get("username")).trim();
        if (user.isEmpty() || user.equals("null")) return ResponseEntity.badRequest().body(Map.of("msg", "사용자 이름이 비었습니다"));
        String secret = Totp.newSecret();
        store.saveOtp(user, box.seal(secret), true);
        store.event("OTP_ENROLL", "INFO", ip(req), user, null, "/_guard/api/otp/enroll", "관리자가 OTP 등록");
        String uri = Totp.otpauthUri(props.otp().issuer(), user, secret);
        return ResponseEntity.ok(Map.of("username", user, "secret", secret, "uri", uri, "qrSvg", QrSvg.of(uri)));
    }

    @PostMapping("/_guard/api/otp/delete")
    public ResponseEntity<?> deleteOtp(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestBody Map<String, String> body) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        String user = String.valueOf(body.get("username"));
        boolean ok = store.deleteOtp(user);
        if (ok) store.event("OTP_DELETE", "INFO", ip(req), user, null, "/_guard/api/otp/delete", "관리자가 OTP 삭제");
        return ResponseEntity.ok(Map.of("ok", ok));
    }

    // ── 개인정보 접속기록 ────────────────────────────────────────

    /** 찾기 — user(계정)·subject(정보주체 번호)·from·to(yyyy-MM-dd) */
    @GetMapping("/_guard/api/audit")
    public ResponseEntity<?> auditSearch(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestParam(required = false) String user, @RequestParam(required = false) String subject,
            @RequestParam(required = false) String from, @RequestParam(required = false) String to,
            @RequestParam(defaultValue = "500") int limit) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        store.event("AUDIT_VIEW", "INFO", ip(req), null, null, "/_guard/api/audit",
                "접속기록 찾기 user=" + nz(user) + " subject=" + nz(subject) + " " + nz(from) + "~" + nz(to)); // 기록을 본 것도 기록
        return ResponseEntity.ok(Map.of("active", audit.active(), "rows", audit.search(user, subject, from, to, limit)));
    }

    /** 월간 점검 — month=yyyy-MM (없으면 이번 달) */
    @GetMapping("/_guard/api/audit/report")
    public ResponseEntity<?> auditReport(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestParam(required = false) String month) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        YearMonth m;
        try {
            m = month == null || month.isBlank() ? YearMonth.now() : YearMonth.parse(month.trim());
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("msg", "month 는 yyyy-MM 입니다"));
        }
        store.event("AUDIT_REPORT", "INFO", ip(req), null, null, "/_guard/api/audit/report", "월간 점검 " + m);
        return ResponseEntity.ok(audit.report(m));
    }

    /** 한 달 치 CSV 내려받기(보관·제출용) */
    @GetMapping("/_guard/api/audit/csv")
    public void auditCsv(HttpServletRequest req, HttpServletResponse res, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestParam(required = false) String month) throws java.io.IOException {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) {
            res.setStatus(denied.getStatusCode().value());
            res.setContentType("application/json;charset=UTF-8");
            res.getWriter().write(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(denied.getBody()));
            return;
        }
        YearMonth m;
        try {
            m = month == null || month.isBlank() ? YearMonth.now() : YearMonth.parse(month.trim());
        } catch (Exception e) {
            res.sendError(400, "month 는 yyyy-MM 입니다");
            return;
        }
        store.event("AUDIT_EXPORT", "WARN", ip(req), null, null, "/_guard/api/audit/csv", "접속기록 CSV 내려받기 " + m);
        res.setContentType("text/csv;charset=UTF-8");
        res.setHeader("Content-Disposition", "attachment; filename=\"moca-guard-audit-" + m + ".csv\"");
        res.setHeader("Cache-Control", "no-store");
        audit.csv(m, res.getWriter());
    }

    /** 월간 점검 보고서 PDF(출력해 소명·서명 받는 결재용) */
    @GetMapping("/_guard/api/audit/pdf")
    public void auditPdf(HttpServletRequest req, HttpServletResponse res, @RequestHeader(value = "X-Guard-Token", required = false) String token,
            @RequestParam(required = false) String month) throws java.io.IOException {
        ResponseEntity<?> denied = check(req, token);
        if (denied == null && !PdfCanvas.available())
            denied = ResponseEntity.status(503).body(Map.of("msg", "한글 TrueType 글꼴(.ttf)이 없어 PDF 를 만들 수 없습니다 — GUARD_PDF_FONT=글꼴 경로 로 지정하세요"));
        YearMonth m = null;
        if (denied == null) {
            try {
                m = month == null || month.isBlank() ? YearMonth.now() : YearMonth.parse(month.trim());
            } catch (Exception e) {
                denied = ResponseEntity.badRequest().body(Map.of("msg", "month 는 yyyy-MM 입니다"));
            }
        }
        if (denied != null) {
            res.setStatus(denied.getStatusCode().value());
            res.setContentType("application/json;charset=UTF-8");
            res.getWriter().write(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(denied.getBody()));
            return;
        }
        java.nio.file.Path tmp = java.nio.file.Files.createTempFile("moca-guard-audit-", ".pdf");
        try {
            AuditPdf.write(audit.report(m), props.upstream(), tmp, java.time.LocalDateTime.now());
            store.event("AUDIT_EXPORT", "WARN", ip(req), null, null, "/_guard/api/audit/pdf", "월간 점검 PDF 내려받기 " + m);
            res.setContentType("application/pdf");
            res.setHeader("Content-Disposition", "attachment; filename=\"moca-guard-audit-" + m + ".pdf\"");
            res.setHeader("Cache-Control", "no-store");
            res.setContentLengthLong(java.nio.file.Files.size(tmp));
            java.nio.file.Files.copy(tmp, res.getOutputStream());
        } finally {
            java.nio.file.Files.deleteIfExists(tmp);
        }
    }

    /** 문자 알림 시험 — 공격을 일으키지 않고 설정한 받는 사람에게 한 통씩 보내 업체 응답을 돌려준다(설치 직후 확인용) */
    @PostMapping("/_guard/api/sms/test")
    public ResponseEntity<?> smsTest(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        if (!alerts.smsOn()) return ResponseEntity.badRequest().body(Map.of("msg", "문자 알림이 꺼져 있습니다 — guard.sms.url 과 받는 번호(GUARD_SMS_TO)를 넣으세요"));
        java.util.List<Object> results = new java.util.ArrayList<>();
        for (String to : alerts.smsTo()) results.add(alerts.smsOne(to, "[MOCA Guard] 문자 알림 시험입니다. 차단이 생기면 이 번호로 알립니다.", "SMS_TEST"));
        store.event("SMS_TEST", "INFO", ip(req), null, null, "/_guard/api/sms/test", "문자 알림 시험 " + results.size() + "건");
        return ResponseEntity.ok(Map.of("results", results));
    }

    @GetMapping("/_guard/api/audit/verify")
    public ResponseEntity<?> auditVerify(HttpServletRequest req, @RequestHeader(value = "X-Guard-Token", required = false) String token) {
        ResponseEntity<?> denied = check(req, token);
        if (denied != null) return denied;
        return ResponseEntity.ok(audit.verify());
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    // ── 안쪽 ─────────────────────────────────────────────────────

    private ResponseEntity<?> check(HttpServletRequest req, String token) {
        String expected = expectedToken();
        if (expected == null) return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("msg", "관리 토큰이 설정되지 않아 관리 API 가 꺼져 있습니다 (GUARD_ADMIN_TOKEN)"));
        if (!engine.adminAllows(ip(req))) return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("msg", "관리 허용 대역 밖입니다"));
        if (token == null && MocaGateController.isAdminSession(req) && "GET".equals(req.getMethod())) return null; // 관제 화면(로그인 세션)의 PDF·CSV 내려받기
        if (token == null || !MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), token.trim().getBytes(StandardCharsets.UTF_8))) {
            store.event("ADMIN_DENY", "WARN", ip(req), null, null, req.getRequestURI(), "관리 토큰 불일치");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("msg", "관리 토큰이 맞지 않습니다"));
        }
        return null;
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
}
