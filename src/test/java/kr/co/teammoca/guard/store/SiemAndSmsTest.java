package kr.co.teammoca.guard.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import kr.co.teammoca.guard.config.GuardProperties;

class SiemAndSmsTest {

    @Test
    void cefEscapesHeaderAndExtension() {
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("src", "10.1.1.5");
        f.put("suser", "hong");
        f.put("msg", "a=b\\c\nd");
        String c = SiemForwarder.cef("2026-11-06 10:00:00", "BLOCK", "USER_LOCK", "계정|잠금", f);
        assertTrue(c.startsWith("CEF:0|teammoca|MOCA Guard|0.1|USER_LOCK|계정\\|잠금|8|rt="), c);
        assertTrue(c.contains(" src=10.1.1.5 suser=hong msg=a\\=b\\\\c\\nd"), c);
    }

    @Test
    void sendsSyslogOverUdp() throws Exception {
        try (DatagramSocket server = new DatagramSocket(0)) {
            server.setSoTimeout(3000);
            GuardProperties props = new GuardProperties(null, null, null, null, null, null, null, null, null, null,
                    new GuardProperties.Siem("127.0.0.1", server.getLocalPort(), "udp", "cef", "WARN", false), null);
            SiemForwarder siem = new SiemForwarder(props);
            siem.event("2026-11-06 10:00:00", "LOGIN_OK", "INFO", "10.1.1.5", "hong", null, "/login", "로그인 성공"); // 수준 미달 — 안 감
            siem.event("2026-11-06 10:00:01", "STUFFING", "BLOCK", "10.1.1.9", null, null, "/login", "계정 대입 의심");
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            server.receive(p);
            String line = new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8);
            assertTrue(line.startsWith("<164>1 "), line); // local4 · warning
            assertTrue(line.contains(" moca-guard - STUFFING - CEF:0|teammoca|MOCA Guard|0.1|STUFFING|계정 대입 차단|8|"), line);
            assertTrue(line.contains("src=10.1.1.9"), line);
            siem.shutdown();
        }
    }

    @Test
    void smsTemplateEscapesByContentType() {
        String text = AlertNotifier.smsText("BLOCK", "USER_LOCK", "10.1.1.5", "hong");
        assertEquals("[MOCA Guard] 차단 계정 잠금 hong 10.1.1.5", text);
        assertEquals("{\"to\":\"010-1234-5678\",\"text\":\"a \\\"b\\\"\"}", AlertNotifier.fill("{\"to\":\"{to}\",\"text\":\"{text}\"}", "application/json", "010-1234-5678", "a \"b\""));
        assertEquals("receiver=01012345678&msg=%5BMOCA+Guard%5D+%EC%B0%A8%EB%8B%A8", AlertNotifier.fill("receiver={to}&msg={text}", "application/x-www-form-urlencoded", "01012345678", "[MOCA Guard] 차단"));
        assertTrue(new GuardProperties.Sms("http://x", null, null, List.of(""), null, null).to().isEmpty(), "빈 번호는 버린다");
    }
}
