package kr.co.teammoca.guard.web;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kr.co.teammoca.guard.config.GuardProperties;
import kr.co.teammoca.guard.core.GuardEngine;
import kr.co.teammoca.guard.core.GuardEngine.Decision;
import kr.co.teammoca.guard.core.GuardEngine.Verdict;
import kr.co.teammoca.guard.net.IpRules;
import kr.co.teammoca.guard.store.AuditLog;
import kr.co.teammoca.guard.store.GuardStore;

/**
 * 게이트웨이의 문 — /_guard/ 아래(관리 화면·OTP)만 스프링이 받고, 나머지는 전부 검사한 뒤 보호할 시스템으로 넘긴다.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class GuardFilter extends OncePerRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(GuardFilter.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    public static final String OWN_PREFIX = "/_guard/";

    private final GuardProperties props;
    private final GuardEngine engine;
    private final Upstream upstream;
    private final GuardStore store;
    private final IpRules network;
    private final AuditLog audit;

    public GuardFilter(GuardProperties props, GuardEngine engine, Upstream upstream, GuardStore store, AuditLog audit) {
        this.props = props;
        this.engine = engine;
        this.upstream = upstream;
        this.store = store;
        this.audit = audit;
        this.network = new IpRules(props.network().allow());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String ip = IpRules.clientIp(req, props.network().trustForwarded());
        String path = req.getRequestURI();
        if (path.startsWith(OWN_PREFIX) || path.equals("/_guard")) {
            if (!network.allows(ip)) {
                block(req, res, new Decision(Verdict.BLOCK, 403, "허용되지 않은 위치에서의 접속입니다"));
                return;
            }
            chain.doFilter(req, res);
            return;
        }

        long now = System.currentTimeMillis();
        String session = sessionHash(req);
        Decision d = engine.onRequest(ip, path, session, now);
        if (d.verdict() == Verdict.BLOCK) {
            block(req, res, d);
            return;
        }
        if (d.verdict() == Verdict.OTP) {
            askOtp(req, res);
            return;
        }

        try {
            if (isLogin(req)) {
                proxyLogin(req, res, ip, now);
            } else {
                HttpResponse<InputStream> r = upstream.send(req, ip, null);
                long bytes = relay(req, r, res, null);
                audit(req, r, ip, session, bytes);
            }
        } catch (java.net.ConnectException | java.net.http.HttpConnectTimeoutException e) {
            logger.warn("보호할 시스템에 연결하지 못했습니다: {} ({})", props.upstream(), e.toString());
            store.event("UPSTREAM_DOWN", "WARN", ip, null, session, path, "보호할 시스템 연결 실패: " + e.getClass().getSimpleName());
            if (!res.isCommitted()) block(req, res, new Decision(Verdict.BLOCK, 502, "업무 시스템에 연결할 수 없습니다"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            logger.error("요청 전달 실패 ({} {})", req.getMethod(), path, e);
            if (!res.isCommitted()) block(req, res, new Decision(Verdict.BLOCK, 502, "요청을 전달하지 못했습니다"));
        }
    }

    // ── 로그인 ───────────────────────────────────────────────────

    private void proxyLogin(HttpServletRequest req, HttpServletResponse res, String ip, long now) throws Exception {
        byte[] body = req.getInputStream().readAllBytes();
        String username = username(req, body);
        Decision pre = engine.beforeLogin(ip, username, now);
        if (pre.verdict() == Verdict.BLOCK) {
            block(req, res, pre);
            return;
        }
        HttpResponse<InputStream> r = upstream.send(req, ip, body);
        byte[] respBody = r.body().readAllBytes();
        boolean success = loginSucceeded(r, respBody);
        String newSession = sessionFromSetCookie(r);
        if (newSession == null && success) newSession = sessionHash(req);
        engine.afterLogin(ip, username, success, newSession, now);
        relay(req, r, res, respBody);
    }

    private boolean isLogin(HttpServletRequest req) {
        return req.getMethod().equalsIgnoreCase(props.login().method()) && req.getRequestURI().equals(props.login().path());
    }

    /** 보호할 시스템의 응답으로 성공·실패를 가른다 — 설정한 실패 표시 중 하나라도 맞으면 실패 */
    private boolean loginSucceeded(HttpResponse<InputStream> r, byte[] body) {
        GuardProperties.Login L = props.login();
        if (L.failureStatus().contains(r.statusCode())) return false;
        String loc = r.headers().firstValue("location").orElse("");
        if (L.failureLocationContains() != null && !L.failureLocationContains().isBlank() && loc.contains(L.failureLocationContains())) return false;
        if (L.failureBodyContains() != null && !L.failureBodyContains().isBlank()
                && new String(body, StandardCharsets.UTF_8).contains(L.failureBodyContains())) return false;
        if (L.successLocationContains() != null && !L.successLocationContains().isBlank()) return loc.contains(L.successLocationContains());
        return r.statusCode() < 400;
    }

    private String username(HttpServletRequest req, byte[] body) {
        String ct = String.valueOf(req.getContentType()).toLowerCase(Locale.ROOT);
        String key = props.login().usernameParam();
        try {
            String text = new String(body, StandardCharsets.UTF_8);
            if (ct.contains("json")) {
                Map<?, ?> m = JSON.readValue(text, Map.class);
                Object v = m.get(key);
                return v == null ? null : String.valueOf(v);
            }
            for (String pair : text.split("&")) {
                int i = pair.indexOf('=');
                if (i > 0 && URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8).equals(key))
                    return URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            logger.debug("로그인 요청에서 사용자 이름을 읽지 못했습니다: {}", e.toString());
        }
        String q = req.getParameter(key);
        return q;
    }

    // ── 개인정보 접속기록 ────────────────────────────────────────

    /** 처리된(400 미만) 요청 중 기록 대상(정보주체 경로·다운로드 경로·첨부 파일 응답)만 남긴다 */
    private void audit(HttpServletRequest req, HttpResponse<InputStream> r, String ip, String session, long bytes) {
        if (!audit.active() || r.statusCode() >= 400) return;
        try {
            String path = req.getRequestURI();
            boolean attachment = r.headers().firstValue("content-disposition").orElse("").toLowerCase(Locale.ROOT).contains("attachment");
            String subject = audit.subject(path, req.getParameterMap());
            if (subject == null && !attachment) return;
            boolean download = attachment || audit.isDownloadPath(path);
            String full = req.getQueryString() == null ? path : path + "?" + req.getQueryString();
            audit.record(LocalDateTime.now(), engine.userOf(session), ip, req.getMethod(), full,
                    subject == null ? "" : subject, AuditLog.action(req.getMethod(), download), r.statusCode(), bytes);
        } catch (Exception e) {
            logger.error("개인정보 접속기록 처리 실패 ({})", req.getRequestURI(), e);
        }
    }

    // ── 응답 넘기기 ──────────────────────────────────────────────

    /** 응답을 사용자에게 넘기고 보낸 바이트 수를 돌려준다 */
    private long relay(HttpServletRequest req, HttpResponse<InputStream> r, HttpServletResponse res, byte[] buffered) throws IOException {
        res.setStatus(r.statusCode());
        r.headers().map().forEach((name, values) -> {
            String n = name.toLowerCase(Locale.ROOT);
            if (Upstream.SKIP_RESPONSE.contains(n) || n.startsWith(":")) return;
            if (buffered != null && n.equals("content-length")) return;
            for (String v : values) {
                if (n.equals("location")) v = upstream.rewriteLocation(v);
                if (n.equals("set-cookie")) v = hardenCookie(v, req.isSecure());
                res.addHeader(name, v);
            }
        });
        hardenHeaders(res);
        OutputStream out = res.getOutputStream();
        long n;
        if (buffered != null) {
            res.setContentLength(buffered.length);
            out.write(buffered);
            n = buffered.length;
        } else {
            try (InputStream in = r.body()) {
                n = in.transferTo(out);
            }
        }
        out.flush();
        return n;
    }

    /**
     * 업무 시스템이 빠뜨린 보안 헤더를 게이트웨이가 채운다 — 업무 시스템이 이미 준 값은 건드리지 않는다.
     * nosniff(파일 종류 위장 방지) · SAMEORIGIN(다른 사이트가 화면을 덮어씌워 누르게 하는 공격 방지) · 주소 노출 줄이기
     */
    private static void hardenHeaders(HttpServletResponse res) {
        if (!res.containsHeader("X-Content-Type-Options")) res.setHeader("X-Content-Type-Options", "nosniff");
        String csp = res.getHeader("Content-Security-Policy");
        if (!res.containsHeader("X-Frame-Options") && (csp == null || !csp.contains("frame-ancestors"))) res.setHeader("X-Frame-Options", "SAMEORIGIN");
        if (!res.containsHeader("Referrer-Policy")) res.setHeader("Referrer-Policy", "same-origin");
    }

    /** 업무 시스템 쿠키에 빠진 속성을 붙인다 — 세션 쿠키는 HttpOnly(스크립트로 못 읽게), 모든 쿠키 SameSite=Lax, https 면 Secure */
    String hardenCookie(String setCookie, boolean secure) {
        String low = setCookie.toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(setCookie);
        if (setCookie.startsWith(props.network().upstreamSessionCookie() + "=") && !low.contains("httponly")) sb.append("; HttpOnly");
        if (!low.contains("samesite")) sb.append("; SameSite=Lax");
        if (secure && !low.contains("secure")) sb.append("; Secure");
        return sb.toString();
    }

    private void block(HttpServletRequest req, HttpServletResponse res, Decision d) throws IOException {
        res.setStatus(d.status());
        res.setHeader("Cache-Control", "no-store");
        if (wantsHtml(req)) {
            res.setContentType("text/html;charset=UTF-8");
            res.getWriter().write("<!doctype html><meta charset=\"utf-8\"><title>접속 차단</title>"
                    + "<body style=\"font-family:sans-serif;max-width:560px;margin:80px auto;color:#222\">"
                    + "<h2>보안 정책에 따라 요청을 막았습니다</h2><p>" + esc(d.reason()) + "</p>"
                    + "<p style=\"color:#888;font-size:13px\">MOCA Guard · 오류가 아니라면 보안 담당자에게 이 화면을 전달해 주세요.</p></body>");
        } else {
            res.setContentType("application/json;charset=UTF-8");
            res.getWriter().write(JSON.writeValueAsString(Map.of("result", "blocked", "status", d.status(), "msg", d.reason())));
        }
    }

    private void askOtp(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (wantsHtml(req) && "GET".equalsIgnoreCase(req.getMethod())) {
            String next = req.getRequestURI() + (req.getQueryString() == null ? "" : "?" + req.getQueryString());
            res.sendRedirect(OWN_PREFIX + "otp.html?next=" + URLEncoder.encode(next, StandardCharsets.UTF_8));
            return;
        }
        res.setStatus(401);
        res.setContentType("application/json;charset=UTF-8");
        res.getWriter().write(JSON.writeValueAsString(Map.of("result", "otp_required", "msg", "2단계 인증이 필요합니다", "url", OWN_PREFIX + "otp.html")));
    }

    // ── 세션 ─────────────────────────────────────────────────────

    /** 보호할 시스템의 세션 쿠키 값을 해시한 것 — 원래 값은 어디에도 남기지 않는다 */
    String sessionHash(HttpServletRequest req) {
        Cookie[] cs = req.getCookies();
        if (cs == null) return null;
        for (Cookie c : cs) if (c.getName().equals(props.network().upstreamSessionCookie())) return hash(c.getValue());
        return null;
    }

    private String sessionFromSetCookie(HttpResponse<InputStream> r) {
        String name = props.network().upstreamSessionCookie() + "=";
        List<String> list = Upstream.setCookies(r.headers());
        for (String sc : list) {
            if (sc.startsWith(name)) {
                String v = sc.substring(name.length());
                int semi = v.indexOf(';');
                return hash(semi < 0 ? v : v.substring(0, semi));
            }
        }
        return null;
    }

    static String hash(String v) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d, 0, 8);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean wantsHtml(HttpServletRequest req) {
        String a = req.getHeader("Accept");
        return a != null && a.contains("text/html");
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
