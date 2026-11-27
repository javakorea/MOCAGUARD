package kr.co.teammoca.guard.scan;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * 점검 설정 파일(JSON). 예시는 demo/scan-bank.json.
 *
 * <p><b>승인받은 시스템만 점검한다.</b> authorizedBy(누가·언제 승인했는지)가 비면 실행하지 않는다.
 * 점검은 시험 계정·지어낸 계정 이름만 쓰고, 횟수는 아래 상한을 넘지 못한다 — 진짜 공격이 아니라 「방어가 있는지」만 확인한다.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ScanConfig(
        String target,
        String authorizedBy,
        String sessionCookie,
        Login login,
        TestAccount testAccount,
        String protectedPath,
        List<String> paths,
        boolean crawl,
        int maxPages,
        Limits limits,
        List<String> checks,
        String scanFrom,
        List<Idor> idor) {

    public static final int MAX_BRUTE = 20, MAX_STUFFING = 20, MAX_BURST = 300;

    public ScanConfig {
        // external = 인터넷(사외)에서 돌리는 점검 — 로그인 화면이 열리면 「외부 노출」로 본다. internal = 사내망에서
        if (scanFrom == null || scanFrom.isBlank()) scanFrom = "internal";
        if (target != null && target.endsWith("/")) target = target.substring(0, target.length() - 1);
        if (sessionCookie == null || sessionCookie.isBlank()) sessionCookie = "JSESSIONID";
        if (login == null) login = new Login(null, null, null, null, null, null, null);
        if (protectedPath == null || protectedPath.isBlank()) protectedPath = "/";
        if (paths == null) paths = List.of();
        if (maxPages <= 0) maxPages = 50;
        maxPages = Math.min(maxPages, 300);
        if (limits == null) limits = new Limits(0, 0, 0, null);
        if (checks == null || checks.isEmpty()) checks = List.of("headers", "mfa", "unauth", "idor", "bruteforce", "burst", "stuffing");
        if (idor == null) idor = List.of();
    }

    /**
     * 권한 검사 누락(IDOR) 점검 대상 — 주소의 번호만 바꾸면 남의 정보가 보이는지.
     * path 의 {id} 자리에 ownIds(시험 계정이 볼 수 있어야 하는 번호)와 otherIds(시험 계정이 보면 안 되는 남의 번호)를 넣어 본다.
     * 남의 번호는 고객사가 시험용으로 정해 준 것만 쓴다.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Idor(String path, List<String> ownIds, List<String> otherIds) {
        public Idor {
            if (ownIds == null) ownIds = List.of();
            if (otherIds == null) otherIds = List.of();
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Login(String path, String method, String usernameParam, String passwordParam, String contentType,
                        List<Integer> failureStatus, String failureBodyContains) {
        public Login {
            if (path == null || path.isBlank()) path = "/login";
            if (method == null || method.isBlank()) method = "POST";
            if (usernameParam == null || usernameParam.isBlank()) usernameParam = "username";
            if (passwordParam == null || passwordParam.isBlank()) passwordParam = "password";
            if (contentType == null || contentType.isBlank()) contentType = "form";
            if (failureStatus == null) failureStatus = List.of(401, 403);
        }
    }

    /** 점검 전용 시험 계정 — 점검 뒤 잠길 수 있으니 실제 직원 계정을 쓰지 않는다 */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TestAccount(String username, String password) { }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Limits(int bruteForceAttempts, int stuffingAccounts, int burstRequests, String burstPath) {
        public Limits {
            bruteForceAttempts = clamp(bruteForceAttempts, 8, MAX_BRUTE);
            stuffingAccounts = clamp(stuffingAccounts, 6, MAX_STUFFING);
            burstRequests = clamp(burstRequests, 100, MAX_BURST);
        }
    }

    private static int clamp(int v, int def, int max) {
        return v <= 0 ? def : Math.min(v, max);
    }
}
