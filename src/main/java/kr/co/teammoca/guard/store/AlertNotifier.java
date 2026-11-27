package kr.co.teammoca.guard.store;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.annotation.PreDestroy;
import kr.co.teammoca.guard.config.GuardProperties;

/**
 * 차단·경고 알림 — 접속 기록을 남길 때 기준 수준 이상이면 웹훅으로 보낸다.
 * 보내기는 별도 스레드에서 한다(알림이 늦거나 실패해도 요청 처리를 붙잡지 않게). 같은 일은 cooldown 안에 한 번만.
 */
@Component
public class AlertNotifier {

    private static final Logger logger = LoggerFactory.getLogger(AlertNotifier.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Map<String, Integer> RANK = Map.of("INFO", 0, "WARN", 1, "BLOCK", 2);

    private final GuardProperties.Alert cfg;
    private final GuardProperties.Sms sms;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ExecutorService pool = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "guard-alert");
        t.setDaemon(true);
        return t;
    });
    private final Map<String, Long> lastSent = new ConcurrentHashMap<>();

    public AlertNotifier(GuardProperties props) {
        this.cfg = props.alert();
        this.sms = props.sms();
        if (enabled()) logger.info("차단 알림 웹훅 사용 — 수준 {} 이상, 같은 일 {}초에 한 번", cfg.level(), cfg.cooldownSeconds());
        if (sms.on()) logger.info("문자 알림 사용 — 받는 사람 {}명, 수준 {} 이상", sms.to().size(), sms.level());
    }

    public boolean enabled() {
        return cfg.webhookUrl() != null && !cfg.webhookUrl().isBlank();
    }

    public void maybeSend(String at, String type, String level, String ip, String user, String path, String detail) {
        boolean hook = enabled() && RANK.getOrDefault(level, 0) >= RANK.getOrDefault(cfg.level(), 2);
        boolean toPhone = sms.on() && RANK.getOrDefault(level, 0) >= RANK.getOrDefault(sms.level(), 2);
        if (!hook && !toPhone) return;
        String key = type + "|" + ip + "|" + user;
        long now = System.currentTimeMillis();
        Long prev = lastSent.get(key);
        if (prev != null && now - prev < cfg.cooldownSeconds() * 1000L) return;
        lastSent.put(key, now);
        lastSent.values().removeIf(t -> now - t > cfg.cooldownSeconds() * 1000L * 4);
        if (toPhone) sendSms(level, type, ip, user);
        if (!hook) return;

        String text = "[MOCA Guard] " + ("BLOCK".equals(level) ? "차단" : "경고") + " · " + EventNames.orType(type)
                + " · IP " + ip + (user == null ? "" : " · 계정 " + user) + (path == null ? "" : " · " + path) + "\n" + detail;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("text", text);
        body.put("at", at);
        body.put("type", type);
        body.put("level", level);
        body.put("ip", ip);
        body.put("username", user);
        body.put("path", path);
        body.put("detail", detail);
        pool.submit(() -> {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(cfg.webhookUrl())).timeout(Duration.ofSeconds(10))
                        .header("Content-Type", "application/json; charset=utf-8")
                        .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body))).build();
                HttpResponse<Void> r = http.send(req, HttpResponse.BodyHandlers.discarding());
                if (r.statusCode() >= 300) logger.warn("차단 알림 응답 {} (type={})", r.statusCode(), type);
            } catch (Exception e) {
                logger.warn("차단 알림을 보내지 못했습니다 (type={}): {}", type, e.toString());
            }
        });
    }

    /** 문자 — 짧게(한글 45자 안팎 = 단문 90바이트에 맞춘다): [MOCA Guard] 차단 계정 잠금 hong 10.1.1.5 */
    static String smsText(String level, String type, String ip, String user) {
        String s = "[MOCA Guard] " + ("BLOCK".equals(level) ? "차단" : "경고") + " " + EventNames.orType(type) + (user == null ? "" : " " + user) + " " + ip;
        return s.length() > 60 ? s.substring(0, 60) : s;
    }

    /** 템플릿의 {to}·{text} 를 내용 형식에 맞게 이스케이프해 넣는다 — JSON 이면 JSON 문자열 안, form 이면 URL 인코딩 */
    static String fill(String template, String contentType, String to, String text) {
        boolean form = contentType.toLowerCase().contains("form");
        java.util.function.UnaryOperator<String> esc = form
                ? v -> java.net.URLEncoder.encode(v, java.nio.charset.StandardCharsets.UTF_8)
                : v -> { try { String q = JSON.writeValueAsString(v); return q.substring(1, q.length() - 1); } catch (Exception e) { return ""; } };
        return template.replace("{to}", esc.apply(to)).replace("{text}", esc.apply(text));
    }

    private void sendSms(String level, String type, String ip, String user) {
        String text = smsText(level, type, ip, user);
        for (String to : sms.to()) pool.submit(() -> smsOne(to, text, type));
    }

    public boolean smsOn() {
        return sms.on();
    }

    public java.util.List<String> smsTo() {
        return sms.to();
    }

    /** 받는 사람 한 명에게 한 통 — 업체 응답(상태·본문 앞부분)을 돌려준다. 업체는 오류도 200 으로 주는 일이 많아 본문을 로그에 남긴다 */
    public Map<String, Object> smsOne(String to, String text, String type) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("to", mask(to));
        try {
            String body = fill(sms.body(), sms.contentType(), to.trim(), text);
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(sms.url())).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", sms.contentType() + (sms.contentType().contains("charset") ? "" : "; charset=utf-8"))
                    .POST(HttpRequest.BodyPublishers.ofString(body));
            sms.headers().forEach(b::header);
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            String rb = r.body() == null ? "" : r.body();
            rb = rb.length() > 300 ? rb.substring(0, 300) : rb;
            out.put("status", r.statusCode());
            out.put("response", rb);
            if (r.statusCode() >= 300) logger.warn("문자 알림 응답 {} (type={}, 받는 사람 {}): {}", r.statusCode(), type, mask(to), rb);
            else logger.info("문자 알림 응답 {} (type={}, 받는 사람 {}): {}", r.statusCode(), type, mask(to), rb);
        } catch (Exception e) {
            out.put("error", e.toString());
            logger.warn("문자 알림을 보내지 못했습니다 (type={}): {}", type, e.toString());
        }
        return out;
    }

    /** 전화번호는 기록에 뒤 4자리만 — 010-****-8072 */
    static String mask(String no) {
        String d = no == null ? "" : no.replaceAll("\\D", "");
        return d.length() < 4 ? "****" : "***-****-" + d.substring(d.length() - 4);
    }

    @PreDestroy
    void shutdown() {
        pool.shutdown();
    }
}
