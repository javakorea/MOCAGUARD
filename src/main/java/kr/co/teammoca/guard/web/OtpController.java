package kr.co.teammoca.guard.web;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import kr.co.teammoca.guard.config.GuardProperties;
import kr.co.teammoca.guard.core.GuardEngine;
import kr.co.teammoca.guard.net.IpRules;
import kr.co.teammoca.guard.otp.QrSvg;
import kr.co.teammoca.guard.otp.SecretBox;
import kr.co.teammoca.guard.otp.Totp;
import kr.co.teammoca.guard.store.GuardStore;

/**
 * 2단계 인증 화면(/_guard/otp.html)이 부르는 창구.
 * 비밀번호를 통과한 세션만 쓸 수 있다 — 세션은 보호할 시스템의 세션 쿠키로 알아본다.
 */
@RestController
public class OtpController {

    private final GuardProperties props;
    private final GuardEngine engine;
    private final GuardStore store;
    private final SecretBox box;

    public OtpController(GuardProperties props, GuardEngine engine, GuardStore store, SecretBox box) {
        this.props = props;
        this.engine = engine;
        this.store = store;
        this.box = box;
    }

    /** 지금 세션이 OTP 를 기다리는지, 등록돼 있는지. 직접 등록이 허용되고 아직 없으면 비밀값을 새로 만들어 보여 준다 */
    @GetMapping("/_guard/otp/state")
    public Map<String, Object> state(HttpServletRequest req) {
        Map<String, Object> out = new LinkedHashMap<>();
        String user = engine.otpPendingUser(session(req));
        out.put("pending", user != null);
        if (user == null) return out;
        out.put("user", user);
        Map<String, Object> row = store.otp(user);
        boolean enabled = row != null && ((Number) row.get("ENABLED")).intValue() == 1;
        out.put("enrolled", enabled);
        if (!enabled) {
            if (!props.otp().selfEnroll()) {
                out.put("msg", "OTP 가 등록되지 않은 계정입니다 — 보안 담당자에게 OTP 등록을 요청하세요.");
                return out;
            }
            String secret = row == null ? null : box.open(String.valueOf(row.get("SECRET")));
            if (secret == null) {
                secret = Totp.newSecret();
                store.saveOtp(user, box.seal(secret), false);
            }
            String uri = Totp.otpauthUri(props.otp().issuer(), user, secret);
            out.put("secret", secret);
            out.put("uri", uri);
            out.put("qrSvg", QrSvg.of(uri));
        }
        return out;
    }

    @PostMapping("/_guard/otp/verify")
    public Map<String, Object> verify(HttpServletRequest req, @RequestBody Map<String, String> body) {
        String ip = IpRules.clientIp(req, props.network().trustForwarded());
        String session = session(req);
        String user = engine.otpPendingUser(session);
        Map<String, Object> out = new LinkedHashMap<>();
        if (user == null) {
            out.put("ok", false);
            out.put("msg", "OTP 를 기다리는 로그인이 없습니다 — 다시 로그인하세요.");
            return out;
        }
        Map<String, Object> row = store.otp(user);
        if (row == null) {
            out.put("ok", false);
            out.put("msg", "OTP 가 등록되지 않은 계정입니다.");
            return out;
        }
        boolean enabled = ((Number) row.get("ENABLED")).intValue() == 1;
        if (!enabled && !props.otp().selfEnroll()) {
            out.put("ok", false);
            out.put("msg", "OTP 가 등록되지 않은 계정입니다.");
            return out;
        }
        String secret = box.open(String.valueOf(row.get("SECRET")));
        if (Totp.verify(secret, body.get("code"), System.currentTimeMillis())) {
            if (!enabled) store.enableOtp(user);
            engine.otpPassed(ip, session);
            out.put("ok", true);
            String next = body.get("next");
            out.put("next", next != null && next.startsWith("/") && !next.startsWith("//") ? next : "/");
            return out;
        }
        engine.otpFailed(ip, session, System.currentTimeMillis());
        out.put("ok", false);
        out.put("msg", "OTP 번호가 맞지 않습니다.");
        return out;
    }

    private String session(HttpServletRequest req) {
        Cookie[] cs = req.getCookies();
        if (cs == null) return null;
        for (Cookie c : cs) if (c.getName().equals(props.network().upstreamSessionCookie())) return GuardFilter.hash(c.getValue());
        return null;
    }
}
