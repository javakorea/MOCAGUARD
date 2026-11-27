package kr.co.teammoca.guard.store;

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.YearMonth;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import kr.co.teammoca.guard.config.GuardProperties;

/**
 * 개인정보 접속기록 — 「개인정보의 안전성 확보조치 기준」 제8조가 요구하는 다섯 가지를 남긴다:
 * 계정(누가) · 접속일시(언제) · 접속지(어디서, IP) · 처리한 정보주체(누구의 정보를, 번호) · 수행업무(조회·수정·삭제·다운로드).
 *
 * 위·변조 방지: 행마다 앞 행의 해시를 이어 붙인 SHA-256(해시 사슬)을 둔다. 중간 행을 고치거나 지우면 verify() 가 그 자리를 짚는다.
 * 단, DB 를 통째로 다시 쓰는 사람은 사슬도 다시 계산할 수 있으므로 월간 점검 보고서의 「마지막 해시」를 밖(출력·결재 문서)에 남겨 대조한다.
 * 업무 시스템의 응답을 받은 뒤(상태 400 미만 = 실제로 처리된 것)만 남긴다 — 막힌 시도는 GUARD_EVENT 에 있다.
 */
@Component
public class AuditLog {

    private static final Logger logger = LoggerFactory.getLogger(AuditLog.class);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    static final String GENESIS = "0".repeat(64);
    public static final String NO_USER = "(로그인 확인 안 됨)";

    private final JdbcTemplate jdbc;
    private final GuardProperties.Audit cfg;
    private final List<Pattern> subjects = new ArrayList<>();
    private final List<Pattern> downloads = new ArrayList<>();
    private final SiemForwarder siem;
    private String lastHash;

    public AuditLog(GuardProperties props, GuardStore store) {
        this.jdbc = store.jdbc();
        this.siem = store.siem();
        this.cfg = props.audit();
        for (String p : cfg.paths()) subjects.add(compile(p));
        for (String p : cfg.downloadPaths()) downloads.add(compile(p));
        jdbc.execute("CREATE TABLE IF NOT EXISTS GUARD_AUDIT ("
                + "ID INTEGER PRIMARY KEY AUTOINCREMENT, AT TEXT NOT NULL, USERNAME TEXT, IP TEXT, METHOD TEXT, PATH TEXT,"
                + " SUBJECT TEXT, ACTION TEXT, STATUS INTEGER, BYTES INTEGER, PREV_HASH TEXT NOT NULL, HASH TEXT NOT NULL)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS IX_GUARD_AUDIT_AT ON GUARD_AUDIT(AT)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS IX_GUARD_AUDIT_SUBJECT ON GUARD_AUDIT(SUBJECT)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS IX_GUARD_AUDIT_USER ON GUARD_AUDIT(USERNAME, AT)");
        List<String> last = jdbc.queryForList("SELECT HASH FROM GUARD_AUDIT ORDER BY ID DESC LIMIT 1", String.class);
        lastHash = last.isEmpty() ? GENESIS : last.get(0);
    }

    public boolean active() {
        return Boolean.TRUE.equals(cfg.enabled()) && (!subjects.isEmpty() || !downloads.isEmpty());
    }

    /**
     * 기록 대상인지 보고 정보주체 번호를 돌려준다 — 대상이 아니면 null, 대상인데 번호가 없으면 "".
     * paths 의 {id} 자리를 먼저 보고, 없으면 idParams 의 요청 값.
     */
    public String subject(String path, Map<String, String[]> params) {
        boolean hit = false;
        for (Pattern p : subjects) {
            Matcher m = p.matcher(path);
            if (m.matches()) {
                if (m.groupCount() > 0 && m.group(1) != null && !m.group(1).isEmpty()) return m.group(1);
                hit = true;
            }
        }
        boolean dl = isDownloadPath(path);
        if (!hit && !dl) return null;
        if (params != null) for (String k : cfg.idParams()) {
            String[] v = params.get(k);
            if (v != null && v.length > 0 && v[0] != null && !v[0].isBlank()) return v[0].trim();
        }
        return "";
    }

    public boolean isDownloadPath(String path) {
        for (Pattern p : downloads) if (p.matcher(path).matches()) return true;
        return false;
    }

    public static String action(String method, boolean download) {
        if (download) return "다운로드";
        return switch (method.toUpperCase()) {
            case "GET", "HEAD" -> "조회";
            case "DELETE" -> "삭제";
            default -> "수정";
        };
    }

    /** 한 건 기록 — 해시 사슬을 잇기 위해 한 줄로 세운다 */
    public synchronized void record(LocalDateTime at, String user, String ip, String method, String path,
                                    String subject, String action, int status, long bytes) {
        String a = at.format(TS);
        String u = user == null ? NO_USER : user;
        String hash = sha(lastHash, a, u, ip, method, path, subject, action, String.valueOf(status), String.valueOf(bytes));
        try {
            jdbc.update("INSERT INTO GUARD_AUDIT(AT,USERNAME,IP,METHOD,PATH,SUBJECT,ACTION,STATUS,BYTES,PREV_HASH,HASH) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    a, u, ip, method, path, subject, action, status, bytes, lastHash, hash);
            lastHash = hash;
            if (siem != null) siem.audit(a, u, ip, method, path, subject, action, status, bytes);
        } catch (Exception e) {
            logger.error("개인정보 접속기록을 남기지 못했습니다 ({} {})", method, path, e);
        }
    }

    /** 해시 사슬 검사 — 남아 있는 첫 행의 PREV_HASH 를 출발점으로 끝까지 다시 계산한다(보관 기간이 지나 앞이 지워져도 검사된다) */
    public Map<String, Object> verify() {
        Map<String, Object> out = new LinkedHashMap<>();
        String[] prev = { null };
        long[] n = { 0 };
        Object[] broken = { null };
        jdbc.query("SELECT * FROM GUARD_AUDIT ORDER BY ID", rs -> {
            if (broken[0] != null) return;
            String p = rs.getString("PREV_HASH");
            if (prev[0] != null && !prev[0].equals(p)) { broken[0] = rs.getLong("ID"); return; }
            String h = sha(p, rs.getString("AT"), rs.getString("USERNAME"), rs.getString("IP"), rs.getString("METHOD"), rs.getString("PATH"),
                    rs.getString("SUBJECT"), rs.getString("ACTION"), String.valueOf(rs.getInt("STATUS")), String.valueOf(rs.getLong("BYTES")));
            if (!h.equals(rs.getString("HASH"))) { broken[0] = rs.getLong("ID"); return; }
            prev[0] = h;
            n[0]++;
        });
        out.put("ok", broken[0] == null);
        out.put("checked", n[0]);
        out.put("brokenAt", broken[0]);
        out.put("lastHash", prev[0]);
        out.put("msg", broken[0] == null ? n[0] + "건 이상 없음(위·변조 흔적 없음)"
                : "ID " + broken[0] + " 에서 해시가 맞지 않습니다 — 그 행이나 바로 앞 행이 고쳐졌거나 지워졌습니다");
        return out;
    }

    /** 찾기 — 「고객 2번을 누가 봤나」·「김대리가 무엇을 봤나」 */
    public List<Map<String, Object>> search(String user, String subject, String from, String to, int limit) {
        StringBuilder sql = new StringBuilder("SELECT ID,AT,USERNAME,IP,METHOD,PATH,SUBJECT,ACTION,STATUS,BYTES FROM GUARD_AUDIT WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (notBlank(user)) { sql.append(" AND USERNAME = ?"); args.add(user.trim()); }
        if (notBlank(subject)) { sql.append(" AND SUBJECT = ?"); args.add(subject.trim()); }
        if (notBlank(from)) { sql.append(" AND AT >= ?"); args.add(from.trim().length() == 10 ? from.trim() + " 00:00:00" : from.trim()); }
        if (notBlank(to)) { sql.append(" AND AT <= ?"); args.add(to.trim().length() == 10 ? to.trim() + " 23:59:59" : to.trim()); }
        sql.append(" ORDER BY ID DESC LIMIT ?");
        args.add(Math.min(Math.max(limit, 1), 5000));
        return jdbc.queryForList(sql.toString(), args.toArray());
    }

    /**
     * 월간 점검(기준 제8조 ②: 월 1회 이상 점검) — 사람별 처리 현황과, 소명이 필요한 것(대량 처리·업무 시간 외·다운로드·로그인 확인 안 된 처리).
     */
    public Map<String, Object> report(YearMonth month) {
        String from = month.atDay(1) + " 00:00:00", to = month.plusMonths(1).atDay(1) + " 00:00:00";
        String off = offHoursSql();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("month", month.toString());
        out.put("workHours", cfg.workHours());
        out.put("massDistinct", cfg.massDistinct());
        out.put("total", jdbc.queryForObject("SELECT COUNT(*) FROM GUARD_AUDIT WHERE AT >= ? AND AT < ?", Long.class, from, to));
        out.put("subjects", jdbc.queryForObject("SELECT COUNT(DISTINCT SUBJECT) FROM GUARD_AUDIT WHERE AT >= ? AND AT < ? AND SUBJECT <> ''", Long.class, from, to));
        out.put("perUser", jdbc.queryForList("SELECT USERNAME, COUNT(*) AS CNT, COUNT(DISTINCT NULLIF(SUBJECT,'')) AS SUBJECTS,"
                + " SUM(CASE WHEN ACTION='다운로드' THEN 1 ELSE 0 END) AS DOWNLOADS, SUM(" + off + ") AS OFF_HOURS,"
                + " SUM(CASE WHEN ACTION IN ('수정','삭제') THEN 1 ELSE 0 END) AS CHANGES, MIN(AT) AS FIRST_AT, MAX(AT) AS LAST_AT"
                + " FROM GUARD_AUDIT WHERE AT >= ? AND AT < ? GROUP BY USERNAME ORDER BY CNT DESC", from, to));
        out.put("mass", jdbc.queryForList("SELECT USERNAME, substr(AT,1,10) AS DAY, COUNT(DISTINCT SUBJECT) AS SUBJECTS, COUNT(*) AS CNT"
                + " FROM GUARD_AUDIT WHERE AT >= ? AND AT < ? AND SUBJECT <> '' GROUP BY USERNAME, DAY HAVING COUNT(DISTINCT SUBJECT) >= ?"
                + " ORDER BY SUBJECTS DESC LIMIT 200", from, to, cfg.massDistinct()));
        out.put("offHours", jdbc.queryForList("SELECT USERNAME, substr(AT,1,10) AS DAY, COUNT(*) AS CNT, MIN(substr(AT,12,5)) AS FIRST_T,"
                + " MAX(substr(AT,12,5)) AS LAST_T FROM GUARD_AUDIT WHERE AT >= ? AND AT < ? AND " + off + " = 1"
                + " GROUP BY USERNAME, DAY ORDER BY DAY, USERNAME LIMIT 500", from, to));
        out.put("downloads", jdbc.queryForList("SELECT AT, USERNAME, IP, PATH, SUBJECT, BYTES FROM GUARD_AUDIT"
                + " WHERE AT >= ? AND AT < ? AND ACTION = '다운로드' ORDER BY AT LIMIT 500", from, to));
        out.put("noUser", jdbc.queryForObject("SELECT COUNT(*) FROM GUARD_AUDIT WHERE AT >= ? AND AT < ? AND USERNAME = ?", Long.class, from, to, NO_USER));
        out.put("integrity", verify());
        return out;
    }

    /** 한 달 치 CSV(엑셀용 BOM) — 보관·제출용. 열 = 기준 제8조 항목 + 해시 */
    public void csv(YearMonth month, Writer w) throws IOException {
        String from = month.atDay(1) + " 00:00:00", to = month.plusMonths(1).atDay(1) + " 00:00:00";
        w.write('﻿');
        w.write("번호,접속일시,계정,접속지(IP),정보주체(번호),수행업무,방법,경로,결과,바이트,해시\r\n");
        IOException[] err = { null };
        jdbc.query("SELECT * FROM GUARD_AUDIT WHERE AT >= ? AND AT < ? ORDER BY ID", rs -> {
            if (err[0] != null) return;
            try {
                w.write(String.join(",", cell(rs.getString("ID")), cell(rs.getString("AT")), cell(rs.getString("USERNAME")), cell(rs.getString("IP")),
                        cell(rs.getString("SUBJECT")), cell(rs.getString("ACTION")), cell(rs.getString("METHOD")), cell(rs.getString("PATH")),
                        cell(rs.getString("STATUS")), cell(rs.getString("BYTES")), cell(rs.getString("HASH"))));
                w.write("\r\n");
            } catch (IOException e) {
                err[0] = e;
            }
        }, from, to);
        if (err[0] != null) throw err[0];
    }

    /** 보관 기간이 지난 기록을 지운다(매일 03:30) — 사슬은 남은 첫 행의 PREV_HASH 부터 이어서 검사된다 */
    @Scheduled(cron = "0 30 3 * * *")
    public void purge() {
        String before = LocalDateTime.now().minusDays(cfg.retentionDays()).format(TS);
        int n = jdbc.update("DELETE FROM GUARD_AUDIT WHERE AT < ?", before);
        if (n > 0) logger.info("개인정보 접속기록 보관 기간({}일) 지난 {}건 삭제", cfg.retentionDays(), n);
    }

    // ── 안쪽 ─────────────────────────────────────────────────────

    /** 주말 또는 업무 시간 밖이면 1 */
    private String offHoursSql() {
        return "(CASE WHEN strftime('%w', AT) IN ('0','6') OR CAST(strftime('%H', AT) AS INTEGER) < " + cfg.workStart()
                + " OR CAST(strftime('%H', AT) AS INTEGER) >= " + cfg.workEnd() + " THEN 1 ELSE 0 END)";
    }

    /** "/customer/{id}" → 정규식, {id} 는 잡는 무리 하나, ** 는 아무 경로, * 는 한 칸 */
    static Pattern compile(String p) {
        StringBuilder re = new StringBuilder();
        for (int i = 0; i < p.length(); ) {
            if (p.startsWith("{id}", i)) { re.append("([^/]+)"); i += 4; }
            else if (p.startsWith("**", i)) { re.append(".*"); i += 2; }
            else if (p.charAt(i) == '*') { re.append("[^/]*"); i++; }
            else { re.append(Pattern.quote(String.valueOf(p.charAt(i)))); i++; }
        }
        return Pattern.compile(re.toString());
    }

    static String sha(String... parts) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            for (String s : parts) {
                d.update((s == null ? "" : s).getBytes(StandardCharsets.UTF_8));
                d.update((byte) 0x1f); // 칸 구분 — 「ab|c」 와 「a|bc」 가 같은 해시가 되지 않게
            }
            return HexFormat.of().formatHex(d.digest());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String cell(String v) {
        if (v == null) return "";
        String s = v;
        if (!s.isEmpty() && "=+-@".indexOf(s.charAt(0)) >= 0) s = "'" + s; // 엑셀 수식 주입 막기
        return s.contains(",") || s.contains("\"") || s.contains("\n") ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }
}
