package kr.co.teammoca.guard.store;

import java.io.File;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

import javax.sql.DataSource;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.sqlite.SQLiteDataSource;

import kr.co.teammoca.guard.config.GuardProperties;

/**
 * 접속 기록과 OTP 등록을 담는 SQLite 파일 하나(guard.dbFile).
 * 세션 쿠키 값은 그대로 두지 않고 해시 앞부분만 남긴다 — 기록이 새도 세션을 훔쳐 쓸 수 없게.
 */
@Component
public class GuardStore {

    private static final Logger logger = LoggerFactory.getLogger(GuardStore.class);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final JdbcTemplate jdbc;
    private final AlertNotifier alerts;
    private final SiemForwarder siem;

    public GuardStore(GuardProperties props, AlertNotifier alerts) {
        this(props, alerts, null);
    }

    @Autowired
    public GuardStore(GuardProperties props, AlertNotifier alerts, SiemForwarder siem) {
        this.alerts = alerts;
        this.siem = siem;
        File f = new File(props.dbFile());
        if (f.getParentFile() != null) f.getParentFile().mkdirs();
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + f.getPath());
        this.jdbc = new JdbcTemplate((DataSource) ds);
        jdbc.execute("PRAGMA journal_mode=WAL");
        jdbc.execute("CREATE TABLE IF NOT EXISTS GUARD_EVENT ("
                + "ID INTEGER PRIMARY KEY AUTOINCREMENT, AT TEXT NOT NULL, TYPE TEXT NOT NULL, LEVEL TEXT NOT NULL,"
                + " IP TEXT, USERNAME TEXT, SESSION TEXT, PATH TEXT, DETAIL TEXT)");
        jdbc.execute("CREATE INDEX IF NOT EXISTS IX_GUARD_EVENT_AT ON GUARD_EVENT(AT)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS GUARD_OTP ("
                + "USERNAME TEXT PRIMARY KEY, SECRET TEXT NOT NULL, ENABLED INTEGER NOT NULL DEFAULT 0, CREATED TEXT NOT NULL)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS GUARD_SESSION ("
                + "SESSION TEXT PRIMARY KEY, USERNAME TEXT NOT NULL, AT TEXT NOT NULL)");
        logger.info("접속 기록 DB: {}", f.getAbsolutePath());
    }

    JdbcTemplate jdbc() {
        return jdbc;
    }

    SiemForwarder siem() {
        return siem;
    }

    // ── 세션 → 사용자 (게이트웨이를 다시 띄워도 접속기록에 누가 했는지 남게) ──

    public void saveSession(String session, String username) {
        try {
            jdbc.update("INSERT INTO GUARD_SESSION(SESSION,USERNAME,AT) VALUES(?,?,?)"
                    + " ON CONFLICT(SESSION) DO UPDATE SET USERNAME=excluded.USERNAME, AT=excluded.AT",
                    session, username, LocalDateTime.now().format(TS));
        } catch (Exception e) {
            logger.error("세션 사용자를 남기지 못했습니다", e);
        }
    }

    public String sessionUser(String session) {
        List<String> r = jdbc.queryForList("SELECT USERNAME FROM GUARD_SESSION WHERE SESSION = ?", String.class, session);
        return r.isEmpty() ? null : r.get(0);
    }

    /** 로그인한 지 keepDays 일 넘은 세션 표를 비운다 */
    public int purgeSessions(int keepDays) {
        return jdbc.update("DELETE FROM GUARD_SESSION WHERE AT < ?", LocalDateTime.now().minusDays(keepDays).format(TS));
    }

    // ── 접속 기록 ────────────────────────────────────────────────

    public void event(String type, String level, String ip, String username, String session, String path, String detail) {
        String at = LocalDateTime.now().format(TS);
        try {
            jdbc.update("INSERT INTO GUARD_EVENT(AT,TYPE,LEVEL,IP,USERNAME,SESSION,PATH,DETAIL) VALUES(?,?,?,?,?,?,?,?)",
                    at, type, level, ip, username, session, path, detail);
        } catch (Exception e) {
            logger.error("접속 기록을 남기지 못했습니다 (type={})", type, e);
        }
        if (alerts != null) alerts.maybeSend(at, type, level, ip, username, path, detail);
        if (siem != null) siem.event(at, type, level, ip, username, session, path, detail);
    }

    public List<Map<String, Object>> events(int limit, String level) {
        if (level == null || level.isBlank())
            return jdbc.queryForList("SELECT * FROM GUARD_EVENT ORDER BY ID DESC LIMIT ?", limit);
        return jdbc.queryForList("SELECT * FROM GUARD_EVENT WHERE LEVEL = ? ORDER BY ID DESC LIMIT ?", level, limit);
    }

    /** 오늘 종류별 건수 */
    public List<Map<String, Object>> todayCounts() {
        String today = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd"));
        return jdbc.queryForList("SELECT TYPE, LEVEL, COUNT(*) AS CNT FROM GUARD_EVENT WHERE AT >= ? GROUP BY TYPE, LEVEL ORDER BY CNT DESC",
                today + " 00:00:00");
    }

    /** 오래된 기록 정리 — keepDays 일보다 오래된 것 */
    public int purge(int keepDays) {
        String before = LocalDateTime.now().minusDays(keepDays).format(TS);
        return jdbc.update("DELETE FROM GUARD_EVENT WHERE AT < ?", before);
    }

    // ── OTP 등록 (SECRET 은 SecretBox 로 암호화한 글) ─────────────

    public Map<String, Object> otp(String username) {
        List<Map<String, Object>> r = jdbc.queryForList("SELECT * FROM GUARD_OTP WHERE USERNAME = ?", username);
        return r.isEmpty() ? null : r.get(0);
    }

    public void saveOtp(String username, String encSecret, boolean enabled) {
        jdbc.update("INSERT INTO GUARD_OTP(USERNAME,SECRET,ENABLED,CREATED) VALUES(?,?,?,?)"
                        + " ON CONFLICT(USERNAME) DO UPDATE SET SECRET=excluded.SECRET, ENABLED=excluded.ENABLED, CREATED=excluded.CREATED",
                username, encSecret, enabled ? 1 : 0, LocalDateTime.now().format(TS));
    }

    public void enableOtp(String username) {
        jdbc.update("UPDATE GUARD_OTP SET ENABLED = 1 WHERE USERNAME = ?", username);
    }

    public boolean deleteOtp(String username) {
        return jdbc.update("DELETE FROM GUARD_OTP WHERE USERNAME = ?", username) > 0;
    }

    public List<Map<String, Object>> otpUsers() {
        return jdbc.queryForList("SELECT USERNAME, ENABLED, CREATED FROM GUARD_OTP ORDER BY USERNAME");
    }
}
