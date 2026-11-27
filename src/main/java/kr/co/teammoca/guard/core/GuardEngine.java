package kr.co.teammoca.guard.core;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;

import kr.co.teammoca.guard.config.GuardProperties;
import kr.co.teammoca.guard.net.IpRules;
import kr.co.teammoca.guard.store.GuardStore;

/**
 * 판단만 하는 곳 — 요청을 넘길지, 막을지, OTP 를 물을지. 네트워크·서블릿을 모르게 두어 시험하기 쉽게 했다.
 *
 * <p>잠금·카운터는 메모리에 있다(게이트웨이 한 대 기준). 여러 대로 늘리면 Redis 같은 공용 저장소로 옮겨야 한다.
 */
@Component
public class GuardEngine {

    private static final Logger logger = LoggerFactory.getLogger(GuardEngine.class);
    private static final AntPathMatcher PATHS = new AntPathMatcher();

    public enum Verdict { PASS, BLOCK, OTP }

    /** 판단 결과 — BLOCK 이면 status·reason 으로 막는다 */
    public record Decision(Verdict verdict, int status, String reason) {
        static final Decision PASS = new Decision(Verdict.PASS, 0, null);
        static Decision block(int status, String reason) { return new Decision(Verdict.BLOCK, status, reason); }
        static final Decision OTP = new Decision(Verdict.OTP, 0, null);
    }

    private final GuardProperties props;
    private final GuardStore store;
    private final IpRules network;
    private final LockBook locks = new LockBook();

    private final SlidingCounter ipRequests;
    private final SlidingCounter userFailures;
    private final SlidingCounter ipFailures;
    private final SlidingCounter sensitiveViews;
    /** IP → 실패한 사용자 이름들(창 안) — 한 IP 가 여러 계정을 번갈아 넣으면 계정 대입이다 */
    private final Map<String, Map<String, Long>> ipTriedUsers = new ConcurrentHashMap<>();
    /** 세션 해시 → 로그인한 사용자 */
    private final Map<String, String> sessionUser = new ConcurrentHashMap<>();
    /** OTP 를 아직 통과하지 못한 세션 해시 → 사용자 */
    private final Map<String, String> otpPending = new ConcurrentHashMap<>();
    /** 조회량 경고를 이미 남긴 세션(같은 창에서 경고를 되풀이하지 않게) */
    private final Set<String> alerted = ConcurrentHashMap.newKeySet();

    public GuardEngine(GuardProperties props, GuardStore store) {
        this.props = props;
        this.store = store;
        this.network = new IpRules(props.network().allow());
        this.ipRequests = new SlidingCounter(props.rate().windowSeconds() * 1000L);
        long loginWin = props.login().windowMinutes() * 60_000L;
        this.userFailures = new SlidingCounter(loginWin);
        this.ipFailures = new SlidingCounter(loginWin);
        this.sensitiveViews = new SlidingCounter(props.sensitive().windowMinutes() * 60_000L);
    }

    // ── 1·2·5. 모든 요청 ─────────────────────────────────────────

    public Decision onRequest(String ip, String path, String session, long now) {
        if (!network.allows(ip)) {
            store.event("NET_DENY", "BLOCK", ip, null, session, path, "허용 대역 밖 접속");
            return Decision.block(403, "허용되지 않은 위치에서의 접속입니다");
        }
        LockBook.Lock ipLock = locks.active("ip:" + ip, now);
        if (ipLock != null) return Decision.block(429, "이 IP 는 잠시 차단되었습니다 (" + ipLock.reason() + ")");

        if (!matches(path, props.rate().ignorePaths())) {
            int n = ipRequests.add(ip, now);
            if (n > props.rate().maxRequests()) {
                lock("ip:" + ip, now, props.rate().lockMinutes(), "자동화 의심 — " + props.rate().windowSeconds() + "초에 " + n + "회");
                store.event("RATE_LIMIT", "BLOCK", ip, sessionUser.get(nz(session)), session, path,
                        props.rate().windowSeconds() + "초 동안 " + n + "회 요청 — " + props.rate().lockMinutes() + "분 차단");
                return Decision.block(429, "요청이 너무 빠릅니다 — 자동화 접근으로 보고 잠시 차단했습니다");
            }
        }

        if (session != null) {
            LockBook.Lock sLock = locks.active("session:" + session, now);
            if (sLock != null) return Decision.block(403, "이 세션은 차단되었습니다 (" + sLock.reason() + ")");
            if (otpPending.containsKey(session)) return Decision.OTP;
        }

        if (matches(path, props.sensitive().paths())) {
            String who = session != null ? "session:" + session : "ip:" + ip;
            int n = sensitiveViews.add(who, now);
            String user = session == null ? null : sessionUser.get(session);
            if (n > props.sensitive().blockCount()) {
                lock(who, now, props.sensitive().windowMinutes(), "고객 정보 과다 조회");
                store.event("SENSITIVE_BLOCK", "BLOCK", ip, user, session, path,
                        props.sensitive().windowMinutes() + "분에 고객 정보 " + n + "회 조회 — 차단");
                return Decision.block(403, "고객 정보 조회가 비정상적으로 많아 차단했습니다 — 보안 담당자에게 문의하세요");
            }
            if (n > props.sensitive().alertCount() && alerted.add(who)) {
                store.event("SENSITIVE_ALERT", "WARN", ip, user, session, path,
                        props.sensitive().windowMinutes() + "분에 고객 정보 " + n + "회 조회 (경고 기준 " + props.sensitive().alertCount() + ")");
            }
        }
        return Decision.PASS;
    }

    // ── 3. 로그인 ────────────────────────────────────────────────

    /** 로그인 요청을 넘기기 전 — 잠긴 사용자·IP 면 보호할 시스템까지 가지 않는다 */
    public Decision beforeLogin(String ip, String username, long now) {
        LockBook.Lock u = username == null ? null : locks.active("user:" + username, now);
        if (u != null) {
            store.event("LOGIN_BLOCKED", "BLOCK", ip, username, null, props.login().path(), "잠긴 계정 로그인 시도 (" + u.reason() + ")");
            return Decision.block(423, "로그인 실패가 반복되어 계정이 잠시 잠겼습니다");
        }
        return Decision.PASS;
    }

    /** 로그인 응답을 본 뒤 — 실패면 세고 잠그고, 성공이면 세션과 사용자를 잇고 OTP 를 걸어 둔다 */
    public void afterLogin(String ip, String username, boolean success, String newSession, long now) {
        String user = username == null || username.isBlank() ? "(빈 이름)" : username;
        if (success) {
            userFailures.reset(user);
            if (newSession != null) {
                sessionUser.put(newSession, user);
                if (user != null) store.saveSession(newSession, user);
                if (props.otp().enabled() && !props.otp().exemptUsers().contains(user)) otpPending.put(newSession, user);
            }
            store.event("LOGIN_OK", "INFO", ip, user, newSession, props.login().path(),
                    props.otp().enabled() && newSession != null && otpPending.containsKey(newSession) ? "비밀번호 통과 — OTP 대기" : "로그인 성공");
            return;
        }
        int uf = userFailures.add(user, now);
        int ipf = ipFailures.add(ip, now);
        int distinct = triedUsers(ip, user, now);
        store.event("LOGIN_FAIL", "WARN", ip, user, null, props.login().path(),
                "계정 실패 " + uf + "회 · IP 실패 " + ipf + "회 · IP 가 넣어 본 계정 " + distinct + "개");

        GuardProperties.Login L = props.login();
        if (uf >= L.maxUserFailures()) {
            lock("user:" + user, now, L.userLockMinutes(), L.windowMinutes() + "분에 비밀번호 " + uf + "회 틀림");
            store.event("USER_LOCK", "BLOCK", ip, user, null, L.path(), "비밀번호 대입 의심 — 계정 " + L.userLockMinutes() + "분 잠금");
        }
        if (distinct >= L.stuffingDistinctUsers()) {
            lock("ip:" + ip, now, L.ipLockMinutes(), "계정 대입 의심 — 계정 " + distinct + "개 시도");
            store.event("STUFFING", "BLOCK", ip, user, null, L.path(),
                    "한 IP 가 " + L.windowMinutes() + "분에 계정 " + distinct + "개로 로그인 실패 — 계정 대입(크리덴셜 스터핑) 의심, IP " + L.ipLockMinutes() + "분 차단");
        } else if (ipf >= L.maxIpFailures()) {
            lock("ip:" + ip, now, L.ipLockMinutes(), "로그인 실패 " + ipf + "회");
            store.event("IP_LOCK", "BLOCK", ip, user, null, L.path(), "IP 로그인 실패 " + ipf + "회 — " + L.ipLockMinutes() + "분 차단");
        }
    }

    // ── 4. OTP ───────────────────────────────────────────────────

    /** 이 세션으로 로그인한 사용자 — 메모리에 없으면(게이트웨이 재기동 뒤) 세션 표에서 찾는다 */
    public String userOf(String session) {
        if (session == null) return null;
        String u = sessionUser.get(session);
        if (u == null) {
            u = store.sessionUser(session);
            if (u != null) sessionUser.put(session, u);
        }
        return u;
    }

    public String otpPendingUser(String session) {
        return session == null ? null : otpPending.get(session);
    }

    public void otpPassed(String ip, String session) {
        String user = otpPending.remove(session);
        if (user != null) store.event("OTP_OK", "INFO", ip, user, session, "/_guard/otp", "2단계 인증 통과");
    }

    public void otpFailed(String ip, String session, long now) {
        String user = otpPending.get(session);
        int n = userFailures.add("otp:" + user, now);
        store.event("OTP_FAIL", "WARN", ip, user, session, "/_guard/otp", "OTP 틀림 " + n + "회");
        if (n >= props.login().maxUserFailures()) {
            otpPending.remove(session);
            lock("session:" + session, now, props.login().userLockMinutes(), "OTP " + n + "회 틀림");
            lock("user:" + user, now, props.login().userLockMinutes(), "OTP " + n + "회 틀림");
            store.event("USER_LOCK", "BLOCK", ip, user, session, "/_guard/otp", "OTP 대입 의심 — 계정·세션 잠금");
        }
    }

    // ── 관리 ─────────────────────────────────────────────────────

    public List<LockBook.Lock> locks(long now) {
        return locks.list(now);
    }

    public boolean unlock(String key, String byIp) {
        boolean ok = locks.unlock(key);
        if (ok) {
            if (key.startsWith("user:")) userFailures.reset(key.substring(5));
            if (key.startsWith("ip:")) { ipFailures.reset(key.substring(3)); ipTriedUsers.remove(key.substring(3)); ipRequests.reset(key.substring(3)); }
            store.event("UNLOCK", "INFO", byIp, null, null, "/_guard/api/locks", key + " 잠금 해제(관리자)");
        }
        return ok;
    }

    public boolean adminAllows(String ip) {
        return new IpRules(props.admin().allow()).allows(ip);
    }

    @Scheduled(fixedDelay = 60_000)
    public void sweep() {
        long now = System.currentTimeMillis();
        ipRequests.sweep(now);
        userFailures.sweep(now);
        ipFailures.sweep(now);
        sensitiveViews.sweep(now);
        locks.sweep(now);
        long win = props.login().windowMinutes() * 60_000L;
        ipTriedUsers.values().forEach(m -> m.values().removeIf(t -> now - t > win));
        ipTriedUsers.values().removeIf(Map::isEmpty);
        alerted.removeIf(k -> sensitiveViews.count(k, now) <= props.sensitive().alertCount());
        if (sessionUser.size() > 100_000) sessionUser.clear(); // 메모리는 캐시일 뿐 — 원본은 세션 표
    }

    @Scheduled(cron = "0 20 3 * * *")
    public void purgeSessions() {
        store.purgeSessions(7);
    }

    // ── 안쪽 ─────────────────────────────────────────────────────

    private int triedUsers(String ip, String user, long now) {
        Map<String, Long> m = ipTriedUsers.computeIfAbsent(ip, k -> new ConcurrentHashMap<>());
        m.put(user, now);
        long win = props.login().windowMinutes() * 60_000L;
        m.values().removeIf(t -> now - t > win);
        return m.size();
    }

    private void lock(String key, long now, int minutes, String reason) {
        locks.lock(key, now + minutes * 60_000L, reason);
        logger.warn("잠금 {} — {}분 ({})", key, minutes, reason);
    }

    private static boolean matches(String path, List<String> patterns) {
        for (String p : patterns) if (PATHS.match(p, path)) return true;
        return false;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
