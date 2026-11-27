package kr.co.teammoca.guard.store;

import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.annotation.PreDestroy;
import kr.co.teammoca.guard.config.GuardProperties;

/**
 * SIEM 전송 — 탐지·차단 기록(과 원하면 개인정보 접속기록)을 syslog(RFC 5424) 한 줄로 보낸다.
 * 형식은 CEF(Common Event Format — ArcSight·QRadar·Splunk 가 바로 읽는다) 또는 한 줄 JSON.
 * 보내기는 별도 스레드 하나가 한다 — SIEM 이 느리거나 꺼져 있어도 요청 처리를 붙잡지 않는다. 대기열이 차면(1만 건) 버리고 그 수를 센다.
 */
@Component
public class SiemForwarder {

    private static final Logger logger = LoggerFactory.getLogger(SiemForwarder.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Map<String, Integer> RANK = Map.of("INFO", 0, "WARN", 1, "BLOCK", 2);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    static final String VERSION = "0.1";

    private final GuardProperties.Siem cfg;
    private final String hostname;
    private final ExecutorService pool;
    private DatagramSocket udp;
    private Socket tcp;
    private long dropped;

    public SiemForwarder(GuardProperties props) {
        this.cfg = props.siem();
        String h;
        try { h = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { h = "moca-guard"; }
        this.hostname = h.replaceAll("\\s", "_");
        this.pool = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(10_000), r -> {
            Thread t = new Thread(r, "guard-siem");
            t.setDaemon(true);
            return t;
        }, (r, ex) -> { synchronized (this) { dropped++; } });
        if (cfg.on()) logger.info("SIEM 전송 사용 — {}://{}:{} · 형식 {} · 수준 {} 이상{}", cfg.protocol(), cfg.host(), cfg.port(), cfg.format(), cfg.level(),
                cfg.audit() ? " · 개인정보 접속기록 포함" : "");
    }

    public boolean on() {
        return cfg.on();
    }

    /** 탐지·차단 기록 한 건 */
    public void event(String at, String type, String level, String ip, String user, String session, String path, String detail) {
        if (!cfg.on() || RANK.getOrDefault(level, 0) < RANK.getOrDefault(cfg.level(), 0)) return;
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("src", ip);
        f.put("suser", user);
        f.put("request", path);
        f.put("msg", detail);
        f.put("cs1Label", "session");
        f.put("cs1", session);
        submit(at, level, type, name(type), f);
    }

    /** 개인정보 접속기록 한 건(audit=true 일 때만) */
    public void audit(String at, String user, String ip, String method, String path, String subject, String action, int status, long bytes) {
        if (!cfg.on() || !cfg.audit()) return;
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("src", ip);
        f.put("suser", user);
        f.put("requestMethod", method);
        f.put("request", path);
        f.put("act", action);
        f.put("duser", subject); // 정보주체 번호
        f.put("outcome", String.valueOf(status));
        f.put("out", String.valueOf(bytes));
        submit(at, "INFO", "PRIVACY_ACCESS", "개인정보 처리(" + action + ")", f);
    }

    private void submit(String at, String level, String type, String name, Map<String, Object> f) {
        String line = "json".equalsIgnoreCase(cfg.format()) ? syslog(level, type, json(at, level, type, name, f)) : syslog(level, type, cef(at, level, type, name, f));
        pool.execute(() -> send(line));
    }

    // ── 형식 ─────────────────────────────────────────────────────

    /** CEF:0|teammoca|MOCA Guard|0.1|TYPE|이름|심각도|확장 — 머리 칸은 | 와 \ 를, 확장 값은 \ = 줄바꿈을 이스케이프 */
    static String cef(String at, String level, String type, String name, Map<String, Object> f) {
        StringBuilder sb = new StringBuilder("CEF:0|teammoca|MOCA Guard|").append(VERSION).append('|')
                .append(head(type)).append('|').append(head(name)).append('|').append(severity(level)).append('|');
        sb.append("rt=").append(epochMs(at));
        for (Map.Entry<String, Object> e : f.entrySet()) {
            if (e.getValue() == null || String.valueOf(e.getValue()).isEmpty()) continue;
            sb.append(' ').append(e.getKey()).append('=').append(ext(String.valueOf(e.getValue())));
        }
        return sb.toString();
    }

    static String json(String at, String level, String type, String name, Map<String, Object> f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("at", at);
        m.put("product", "MOCA Guard");
        m.put("type", type);
        m.put("name", name);
        m.put("level", level);
        m.putAll(f);
        try { return JSON.writeValueAsString(m); } catch (Exception e) { return "{}"; }
    }

    /** RFC 5424 — <PRI>1 시각 호스트 앱 - MSGID - 본문. 시설 local4(20) */
    String syslog(String level, String type, String msg) {
        int sev = "BLOCK".equals(level) ? 4 : "WARN".equals(level) ? 5 : 6; // warning · notice · informational
        return "<" + (20 * 8 + sev) + ">1 " + OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME) + " " + hostname
                + " moca-guard - " + type + " - " + msg;
    }

    static int severity(String level) {
        return "BLOCK".equals(level) ? 8 : "WARN".equals(level) ? 5 : 3;
    }

    private static String head(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("|", "\\|").replaceAll("[\r\n]", " ");
    }

    private static String ext(String s) {
        return s.replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n");
    }

    private static long epochMs(String at) {
        try { return LocalDateTime.parse(at, TS).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli(); }
        catch (Exception e) { return System.currentTimeMillis(); }
    }

    private static String name(String type) {
        return EventNames.orType(type);
    }

    // ── 보내기 ───────────────────────────────────────────────────

    private void send(String line) {
        byte[] b = line.getBytes(StandardCharsets.UTF_8);
        try {
            if ("tcp".equalsIgnoreCase(cfg.protocol())) {
                for (int attempt = 0; attempt < 2; attempt++) {
                    try {
                        if (tcp == null || tcp.isClosed()) {
                            tcp = new Socket();
                            tcp.connect(new InetSocketAddress(cfg.host(), cfg.port()), 3000);
                        }
                        OutputStream o = tcp.getOutputStream();
                        o.write(b);
                        o.write('\n'); // RFC 6587 줄바꿈 구분
                        o.flush();
                        return;
                    } catch (IOException e) {
                        closeTcp(); // 끊겼으면 한 번 다시 붙는다
                        if (attempt == 1) throw e;
                    }
                }
            } else {
                if (udp == null) udp = new DatagramSocket();
                int n = Math.min(b.length, 65_000);
                udp.send(new DatagramPacket(b, n, InetAddress.getByName(cfg.host()), cfg.port()));
            }
        } catch (Exception e) {
            logger.warn("SIEM 으로 보내지 못했습니다 ({}://{}:{}): {}", cfg.protocol(), cfg.host(), cfg.port(), e.toString());
        }
        long d;
        synchronized (this) { d = dropped; dropped = 0; }
        if (d > 0) logger.warn("SIEM 대기열이 넘쳐 {}건을 버렸습니다", d);
    }

    private void closeTcp() {
        try { if (tcp != null) tcp.close(); } catch (IOException ignored) { }
        tcp = null;
    }

    @PreDestroy
    void shutdown() {
        pool.shutdown();
        try { pool.awaitTermination(2, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        closeTcp();
        if (udp != null) udp.close();
    }
}
