package kr.co.teammoca.guard.config;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * application.yml 의 guard.* — 보호할 시스템마다 바꾸는 값은 전부 여기에 있다.
 * 값이 비면 compact 생성자가 기본값을 넣는다(어떤 줄을 빼도 동작한다).
 */
@ConfigurationProperties("guard")
public record GuardProperties(
        String upstream,
        String dbFile,
        Network network,
        Login login,
        Rate rate,
        Sensitive sensitive,
        Otp otp,
        Admin admin,
        Alert alert,
        Audit audit,
        Siem siem,
        Sms sms) {

    public GuardProperties {
        if (upstream == null || upstream.isBlank()) upstream = "http://127.0.0.1:9000";
        if (upstream.endsWith("/")) upstream = upstream.substring(0, upstream.length() - 1);
        if (dbFile == null || dbFile.isBlank()) dbFile = "data/guard.db";
        if (network == null) network = new Network(null, false, null);
        if (login == null) login = new Login(null, null, null, null, null, null, null, 0, 0, 0, 0, 0, 0);
        if (rate == null) rate = new Rate(0, 0, 0, null);
        if (sensitive == null) sensitive = new Sensitive(null, 0, 0, 0);
        if (otp == null) otp = new Otp(false, null, false, null);
        if (admin == null) admin = new Admin(null, null);
        if (alert == null) alert = new Alert(null, null, 0);
        if (audit == null) audit = new Audit(null, null, null, null, 0, null, 0);
        if (siem == null) siem = new Siem(null, 0, null, null, null, false);
        if (sms == null) sms = new Sms(null, null, null, null, null, null);
    }

    /**
     * 7. SIEM(보안관제 시스템) 전송 — 탐지·차단 기록을 syslog(RFC 5424)로 보낸다. host 가 비면 꺼진다.
     * format: cef(ArcSight·QRadar·Splunk 등이 바로 읽는 CEF — 기본) | json(한 줄 JSON — ELK·Splunk HEC 앞단).
     * protocol: udp(기본) | tcp(줄바꿈 구분). level 이상만(기본 INFO = 전부). audit=true 면 개인정보 접속기록도 보낸다.
     */
    public record Siem(String host, int port, String protocol, String format, String level, boolean audit) {
        public Siem {
            if (port <= 0) port = 514;
            if (protocol == null || protocol.isBlank()) protocol = "udp";
            if (format == null || format.isBlank()) format = "cef";
            if (level == null || level.isBlank()) level = "INFO";
        }

        public boolean on() { return host != null && !host.isBlank(); }
    }

    /**
     * 8. 문자 알림 — 문자 업체 HTTP API 로 보낸다(업체마다 모양이 달라 템플릿으로 맞춘다). url 이 비면 꺼진다.
     * body 의 {to}·{text} 를 받는 사람마다 바꿔 넣는다(contentType 이 json 이면 JSON 문자열로, form 이면 URL 인코딩으로 넣는다).
     * headers 에 업체 인증 값(예: X-API-KEY: ${SMS_KEY})을 둔다. level 이상만(기본 BLOCK), 같은 일은 alert.cooldown-seconds 에 한 번.
     */
    public record Sms(String url, String contentType, String body, List<String> to, java.util.Map<String, String> headers, String level) {
        public Sms {
            if (contentType == null || contentType.isBlank()) contentType = "application/json";
            if (body == null || body.isBlank()) body = "{\"to\":\"{to}\",\"text\":\"{text}\"}";
            to = to == null ? List.of() : to.stream().map(String::trim).filter(s -> !s.isEmpty()).toList();
            if (headers == null) headers = java.util.Map.of();
            if (level == null || level.isBlank()) level = "BLOCK";
        }

        public boolean on() { return url != null && !url.isBlank() && !to.isEmpty(); }
    }

    /**
     * 6. 개인정보 접속기록 — 「개인정보의 안전성 확보조치 기준」 제8조(접속기록 보관·점검)용.
     * paths 의 {id} 자리(또는 idParams 의 요청 값)를 정보주체 번호로 남기고, 누가·언제·어디서·무엇을 했는지 기록한다.
     * downloadPaths 에 맞거나 응답이 첨부 파일(Content-Disposition: attachment)이면 「다운로드」로 적는다.
     * retentionDays: 보관 기간(기본 730일 = 2년). workHours: 업무 시간("08-20") — 밖이거나 주말이면 월간 점검의 「업무 시간 외」.
     * massDistinct: 한 사람이 하루에 서로 다른 정보주체를 이 수 이상 처리하면 월간 점검의 「대량 처리」.
     */
    public record Audit(Boolean enabled, List<String> paths, List<String> idParams, List<String> downloadPaths,
                        int retentionDays, String workHours, int massDistinct) {
        public Audit {
            if (enabled == null) enabled = Boolean.TRUE;
            if (paths == null) paths = List.of();
            if (idParams == null) idParams = List.of();
            if (downloadPaths == null) downloadPaths = List.of();
            if (retentionDays <= 0) retentionDays = 730;
            if (workHours == null || !workHours.matches("\\d{1,2}-\\d{1,2}")) workHours = "08-20";
            if (massDistinct <= 0) massDistinct = 50;
        }

        public int workStart() { return Integer.parseInt(workHours.split("-")[0]); }

        public int workEnd() { return Integer.parseInt(workHours.split("-")[1]); }
    }

    /**
     * 차단·경고를 메신저로 바로 알린다 — 웹훅 주소로 {"text": "..."} 를 POST(슬랙·매터모스트·잔디 등 수신 웹훅과 맞는 모양).
     * level 이상만 보내고(BLOCK 이면 차단만, WARN 이면 경고까지), 같은 종류·IP·사용자는 cooldownSeconds 안에 한 번만 보낸다.
     */
    public record Alert(String webhookUrl, String level, int cooldownSeconds) {
        public Alert {
            if (level == null || level.isBlank()) level = "BLOCK";
            if (cooldownSeconds <= 0) cooldownSeconds = 300;
        }
    }

    /** 1. 내부 시스템을 밖에 열지 않는다 — 허용 대역 밖은 403 */
    public record Network(List<String> allow, boolean trustForwarded, String upstreamSessionCookie) {
        public Network {
            if (allow == null || allow.isEmpty()) allow = List.of("127.0.0.1/32", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16");
            if (upstreamSessionCookie == null || upstreamSessionCookie.isBlank()) upstreamSessionCookie = "JSESSIONID";
        }
    }

    /**
     * 3. 로그인 방어. 로그인 요청(path·method)을 알아보고, 보호할 시스템의 응답으로 성공·실패를 가른다.
     * 실패 판정: failureStatus 에 든 상태 코드 · 응답 본문에 failureBodyContains · 넘겨 보낼 주소에 failureLocationContains.
     */
    public record Login(String path, String method, String usernameParam,
                        List<Integer> failureStatus, String failureBodyContains, String failureLocationContains,
                        String successLocationContains,
                        int maxUserFailures, int maxIpFailures, int stuffingDistinctUsers,
                        int windowMinutes, int userLockMinutes, int ipLockMinutes) {
        public Login {
            if (path == null || path.isBlank()) path = "/login";
            if (method == null || method.isBlank()) method = "POST";
            if (usernameParam == null || usernameParam.isBlank()) usernameParam = "username";
            if (failureStatus == null || failureStatus.isEmpty()) failureStatus = List.of(401, 403);
            if (maxUserFailures <= 0) maxUserFailures = 5;
            if (maxIpFailures <= 0) maxIpFailures = 20;
            if (stuffingDistinctUsers <= 0) stuffingDistinctUsers = 5;
            if (windowMinutes <= 0) windowMinutes = 10;
            if (userLockMinutes <= 0) userLockMinutes = 30;
            if (ipLockMinutes <= 0) ipLockMinutes = 60;
        }
    }

    /** 2. 자동화 접근 — 한 IP 가 windowSeconds 안에 maxRequests 를 넘으면 lockMinutes 동안 막는다 */
    public record Rate(int maxRequests, int windowSeconds, int lockMinutes, List<String> ignorePaths) {
        public Rate {
            if (maxRequests <= 0) maxRequests = 60;
            if (windowSeconds <= 0) windowSeconds = 10;
            if (lockMinutes <= 0) lockMinutes = 15;
            if (ignorePaths == null) ignorePaths = List.of("/css/**", "/js/**", "/images/**", "/favicon.ico");
        }
    }

    /** 5. 조회량 감시 — 고객 정보 경로를 한 세션이 windowMinutes 안에 alertCount 넘게 열면 경고, blockCount 넘으면 차단 */
    public record Sensitive(List<String> paths, int windowMinutes, int alertCount, int blockCount) {
        public Sensitive {
            if (paths == null) paths = List.of("/customer/**");
            if (windowMinutes <= 0) windowMinutes = 10;
            if (alertCount <= 0) alertCount = 30;
            if (blockCount <= 0) blockCount = 100;
        }
    }

    /**
     * 4. 2단계 인증. selfEnroll=false(기본)면 관리자가 등록해 준 사용자만 OTP 를 쓸 수 있고, 등록 안 된 사용자는 들어가지 못한다
     * — 비밀번호를 훔친 사람이 먼저 OTP 를 등록해 버리는 것을 막는다.
     */
    public record Otp(boolean enabled, String issuer, boolean selfEnroll, List<String> exemptUsers) {
        public Otp {
            if (issuer == null || issuer.isBlank()) issuer = "MOCA Guard";
            if (exemptUsers == null) exemptUsers = List.of();
        }
    }

    /** 관리 API·화면(/_guard/) — 토큰과 허용 대역 둘 다 맞아야 연다 */
    public record Admin(String token, List<String> allow) {
        public Admin {
            if (allow == null || allow.isEmpty()) allow = List.of("127.0.0.1/32", "::1/128");
        }
    }
}
