package kr.co.teammoca.guard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import kr.co.teammoca.guard.config.GuardProperties;
import kr.co.teammoca.guard.core.GuardEngine.Verdict;
import kr.co.teammoca.guard.store.GuardStore;

/** 은행 사고 네 가지 수법을 엔진 수준에서 재현한다 */
class GuardEngineTest {

    private GuardEngine engine;
    private final long t0 = 1_800_000_000_000L;

    @BeforeEach
    void setUp() throws Exception {
        Path db = Files.createTempFile("guard-test", ".db");
        GuardProperties props = new GuardProperties("http://127.0.0.1:9", db.toString(),
                new GuardProperties.Network(List.of("10.0.0.0/8", "127.0.0.1/32"), false, null),
                new GuardProperties.Login(null, null, null, null, null, null, null, 5, 20, 5, 10, 30, 60),
                new GuardProperties.Rate(60, 10, 15, null),
                new GuardProperties.Sensitive(List.of("/customer/**"), 10, 30, 100),
                new GuardProperties.Otp(true, null, false, List.of("svc-batch")),
                null, null, null, null, null);
        engine = new GuardEngine(props, new GuardStore(props, null));
    }

    @Test
    void outsideNetworkIsBlocked() {
        assertEquals(Verdict.BLOCK, engine.onRequest("8.8.8.8", "/home", null, t0).verdict());
        assertEquals(Verdict.PASS, engine.onRequest("10.1.1.1", "/home", null, t0).verdict());
    }

    /** KB국민은행형 — 한 계정에 비밀번호를 계속 대입 */
    @Test
    void bruteForceLocksAccount() {
        for (int i = 0; i < 5; i++) engine.afterLogin("10.1.1.1", "hong", false, null, t0 + i);
        assertEquals(Verdict.BLOCK, engine.beforeLogin("10.1.1.1", "hong", t0 + 10).verdict());
        assertEquals(423, engine.beforeLogin("10.9.9.9", "hong", t0 + 10).status(), "다른 IP 에서도 그 계정은 잠겨 있다");
        assertEquals(Verdict.PASS, engine.beforeLogin("10.1.1.1", "kim", t0 + 10).verdict());
        assertEquals(Verdict.BLOCK, engine.beforeLogin("10.1.1.1", "hong", t0 + 29 * 60_000L).verdict());
        assertEquals(Verdict.PASS, engine.beforeLogin("10.1.1.1", "hong", t0 + 31 * 60_000L).verdict(), "잠금 30분 뒤 풀림");
    }

    /** 신한은행형 — 다른 곳에서 샌 계정 목록을 한 IP 에서 돌려 넣기 */
    @Test
    void credentialStuffingBlocksIp() {
        String[] users = { "a01", "a02", "a03", "a04", "a05" };
        for (int i = 0; i < users.length; i++) engine.afterLogin("10.2.2.2", users[i], false, null, t0 + i);
        assertEquals(Verdict.BLOCK, engine.onRequest("10.2.2.2", "/login", null, t0 + 100).verdict());
        assertEquals(Verdict.PASS, engine.onRequest("10.3.3.3", "/login", null, t0 + 100).verdict());
    }

    /** 하나은행형 — 사람이 낼 수 없는 속도의 자동 접근 */
    @Test
    void automationIsRateLimited() {
        Verdict last = Verdict.PASS;
        for (int i = 0; i <= 60; i++) last = engine.onRequest("10.4.4.4", "/menu", null, t0 + i * 50).verdict();
        assertEquals(Verdict.BLOCK, last);
        assertEquals(Verdict.BLOCK, engine.onRequest("10.4.4.4", "/css/a.css", null, t0 + 5000).verdict(), "IP 가 잠기면 정적 파일도 막힌다");
        assertEquals(Verdict.PASS, engine.onRequest("10.4.4.5", "/menu", null, t0 + 5000).verdict(), "다른 IP 는 그대로");
    }

    /** 뚫린 세션이 고객 정보를 긁어 가는 것 — 100건 넘으면 세션 차단 */
    @Test
    void sensitiveBulkReadIsBlocked() {
        Verdict last = Verdict.PASS;
        for (int i = 0; i <= 100; i++) last = engine.onRequest("10.5.5.5", "/customer/" + i, "sess1", t0 + i * 200L).verdict();
        assertEquals(Verdict.BLOCK, last);
        assertEquals(Verdict.BLOCK, engine.onRequest("10.5.5.5", "/home", "sess1", t0 + 30_000).verdict(), "세션째 막힌다");
    }

    /** 비밀번호가 맞아도 OTP 전에는 못 들어간다 · 예외 계정은 바로 통과 */
    @Test
    void otpGate() {
        engine.afterLogin("10.6.6.6", "lee", true, "sessL", t0);
        assertEquals(Verdict.OTP, engine.onRequest("10.6.6.6", "/home", "sessL", t0 + 10).verdict());
        engine.otpPassed("10.6.6.6", "sessL");
        assertEquals(Verdict.PASS, engine.onRequest("10.6.6.6", "/home", "sessL", t0 + 20).verdict());

        engine.afterLogin("10.6.6.6", "svc-batch", true, "sessB", t0);
        assertNull(engine.otpPendingUser("sessB"));
    }

    @Test
    void otpGuessingLocksAccount() {
        engine.afterLogin("10.7.7.7", "park", true, "sessP", t0);
        for (int i = 0; i < 5; i++) engine.otpFailed("10.7.7.7", "sessP", t0 + i);
        assertEquals(Verdict.BLOCK, engine.onRequest("10.7.7.7", "/home", "sessP", t0 + 100).verdict());
        assertEquals(Verdict.BLOCK, engine.beforeLogin("10.7.7.7", "park", t0 + 100).verdict());
    }
}
