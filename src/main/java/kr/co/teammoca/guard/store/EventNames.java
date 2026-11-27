package kr.co.teammoca.guard.store;

import java.util.Map;

/** 기록 종류(GUARD_EVENT.TYPE) → 사람이 읽는 이름 — 관제 화면·알림·문자·SIEM 이 함께 쓴다(한 곳에만 둔다) */
public final class EventNames {

    private static final Map<String, String> NAMES = Map.ofEntries(
            Map.entry("NET_DENY", "허용 대역 밖 접속"), Map.entry("RATE_LIMIT", "자동화 접근 차단"), Map.entry("LOGIN_FAIL", "로그인 실패"),
            Map.entry("LOGIN_OK", "로그인 성공"), Map.entry("LOGIN_BLOCKED", "잠긴 계정 로그인 시도"), Map.entry("USER_LOCK", "계정 잠금"),
            Map.entry("IP_LOCK", "IP 차단"), Map.entry("STUFFING", "계정 대입 차단"), Map.entry("SENSITIVE_ALERT", "고객 정보 과다 조회 경고"),
            Map.entry("SENSITIVE_BLOCK", "고객 정보 과다 조회 차단"), Map.entry("OTP_OK", "OTP 통과"), Map.entry("OTP_FAIL", "OTP 실패"),
            Map.entry("OTP_ENROLL", "OTP 등록"), Map.entry("OTP_DELETE", "OTP 삭제"), Map.entry("UNLOCK", "잠금 해제"),
            Map.entry("ADMIN_DENY", "관리 토큰 오류"), Map.entry("ADMIN_LOGIN", "관제 로그인"), Map.entry("UPSTREAM_DOWN", "업무 시스템 연결 실패"),
            Map.entry("AUDIT_VIEW", "접속기록 찾기"), Map.entry("AUDIT_REPORT", "월간 점검"), Map.entry("AUDIT_EXPORT", "접속기록 내려받기"),
            Map.entry("SMS_TEST", "문자 알림 시험"));

    private EventNames() { }

    /** 모르는 종류면 null */
    public static String of(String type) {
        return type == null ? null : NAMES.get(type);
    }

    public static String orType(String type) {
        String n = of(type);
        return n == null ? String.valueOf(type) : n;
    }
}
