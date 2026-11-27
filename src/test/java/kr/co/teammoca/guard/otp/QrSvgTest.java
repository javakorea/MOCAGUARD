package kr.co.teammoca.guard.otp;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class QrSvgTest {

    @Test
    void makesSvgWithModules() {
        String svg = QrSvg.of(Totp.otpauthUri("MOCA Guard", "hong", Totp.newSecret()));
        assertTrue(svg.startsWith("<svg"));
        assertTrue(svg.contains("<path d=\"M"));
        assertTrue(svg.length() > 1000, "QR 칸이 그려져야 한다");
    }
}
