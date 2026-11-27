package kr.co.teammoca.guard.otp;

import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * RFC 6238 시간 기반 OTP(30초·6자리·HMAC-SHA1) — Google Authenticator·MS Authenticator·네이버 OTP 등 표준 앱과 맞는다.
 * 외부 라이브러리 없이 구현한다(폐쇄망 반입 심사를 줄이기 위해).
 */
public final class Totp {

    private static final String B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RND = new SecureRandom();

    private Totp() { }

    /** 새 비밀값(Base32, 160비트) */
    public static String newSecret() {
        byte[] b = new byte[20];
        RND.nextBytes(b);
        return base32(b);
    }

    /** 앞뒤 한 칸(±30초)까지 맞으면 통과 — 폰 시계가 조금 어긋나도 쓸 수 있게 */
    public static boolean verify(String secretB32, String code, long nowMillis) {
        if (code == null) return false;
        String c = code.replaceAll("\\s", "");
        if (!c.matches("\\d{6}")) return false;
        long step = nowMillis / 1000 / 30;
        byte[] key = unbase32(secretB32);
        for (long s = step - 1; s <= step + 1; s++) {
            if (constantEquals(code(key, s), c)) return true;
        }
        return false;
    }

    static String code(byte[] key, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int off = h[h.length - 1] & 0x0F;
            int bin = ((h[off] & 0x7F) << 24) | ((h[off + 1] & 0xFF) << 16) | ((h[off + 2] & 0xFF) << 8) | (h[off + 3] & 0xFF);
            return String.format("%06d", bin % 1_000_000);
        } catch (Exception e) {
            throw new IllegalStateException("OTP 계산 실패", e);
        }
    }

    /** OTP 앱에 넣는 주소 — QR 로 만들어 보여 주거나, 비밀값을 앱에 직접 입력한다 */
    public static String otpauthUri(String issuer, String username, String secretB32) {
        String label = enc(issuer) + ":" + enc(username);
        return "otpauth://totp/" + label + "?secret=" + secretB32 + "&issuer=" + enc(issuer) + "&algorithm=SHA1&digits=6&period=30";
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static boolean constantEquals(String a, String b) {
        if (a.length() != b.length()) return false;
        int r = 0;
        for (int i = 0; i < a.length(); i++) r |= a.charAt(i) ^ b.charAt(i);
        return r == 0;
    }

    static String base32(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int buf = 0, bits = 0;
        for (byte b : data) {
            buf = (buf << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(B32.charAt((buf >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) sb.append(B32.charAt((buf << (5 - bits)) & 31));
        return sb.toString();
    }

    static byte[] unbase32(String s) {
        String in = s.toUpperCase().replaceAll("[\\s=-]", "");
        ByteBuffer out = ByteBuffer.allocate(in.length() * 5 / 8);
        int buf = 0, bits = 0;
        for (char ch : in.toCharArray()) {
            int v = B32.indexOf(ch);
            if (v < 0) throw new IllegalArgumentException("Base32 가 아닌 글자: " + ch);
            buf = (buf << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out.put((byte) ((buf >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }
        byte[] r = new byte[out.position()];
        out.flip();
        out.get(r);
        return r;
    }
}
