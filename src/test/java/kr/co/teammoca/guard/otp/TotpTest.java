package kr.co.teammoca.guard.otp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class TotpTest {

    /** RFC 6238 부록 B 시험값(SHA1, 비밀 "12345678901234567890") — 8자리 값의 뒤 6자리 */
    @Test
    void rfc6238Vectors() {
        byte[] key = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        assertEquals("287082", Totp.code(key, 59 / 30));
        assertEquals("081804", Totp.code(key, 1111111109L / 30));
        assertEquals("050471", Totp.code(key, 1111111111L / 30));
        assertEquals("005924", Totp.code(key, 1234567890L / 30));
        assertEquals("279037", Totp.code(key, 2000000000L / 30));
    }

    @Test
    void base32RoundTripAndVerifyWindow() {
        String secret = Totp.newSecret();
        byte[] key = Totp.unbase32(secret);
        assertEquals(secret, Totp.base32(key));
        long now = 1_800_000_000_000L;
        String current = Totp.code(key, now / 1000 / 30);
        String previous = Totp.code(key, now / 1000 / 30 - 1);
        String old = Totp.code(key, now / 1000 / 30 - 3);
        assertTrue(Totp.verify(secret, current, now));
        assertTrue(Totp.verify(secret, previous, now), "30초 어긋남까지는 통과");
        assertFalse(Totp.verify(secret, old, now), "90초 지난 번호는 거절");
        assertFalse(Totp.verify(secret, "12345", now));
        assertFalse(Totp.verify(secret, null, now));
    }
}
