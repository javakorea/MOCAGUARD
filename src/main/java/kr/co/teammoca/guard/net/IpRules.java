package kr.co.teammoca.guard.net;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;

/** 접속 IP 알아내기와 CIDR 대역 검사 */
public final class IpRules {

    private final List<Cidr> ranges;

    public IpRules(List<String> cidrs) {
        List<Cidr> list = new ArrayList<>();
        for (String c : cidrs) list.add(Cidr.parse(c.trim()));
        this.ranges = List.copyOf(list);
    }

    public boolean allows(String ip) {
        try {
            byte[] addr = InetAddress.getByName(stripZone(ip)).getAddress();
            for (Cidr c : ranges) if (c.contains(addr)) return true;
        } catch (Exception e) {
            return false;
        }
        return false;
    }

    /**
     * 접속 IP. trustForwarded=true 는 MOCA Guard 앞에 믿을 수 있는 프록시(L4·WAF)가 있을 때만 켠다 —
     * 아니면 공격자가 X-Forwarded-For 를 지어내 허용 대역인 척할 수 있다.
     */
    public static String clientIp(HttpServletRequest req, boolean trustForwarded) {
        if (trustForwarded) {
            String xff = req.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) return xff.split(",")[0].trim();
        }
        return req.getRemoteAddr();
    }

    private static String stripZone(String ip) {
        int i = ip.indexOf('%');
        return i < 0 ? ip : ip.substring(0, i);
    }

    record Cidr(byte[] net, int bits) {
        static Cidr parse(String s) {
            try {
                String[] p = s.split("/");
                byte[] a = InetAddress.getByName(p[0]).getAddress();
                int bits = p.length > 1 ? Integer.parseInt(p[1]) : a.length * 8;
                return new Cidr(a, bits);
            } catch (Exception e) {
                throw new IllegalArgumentException("CIDR 형식이 아닙니다: " + s, e);
            }
        }

        boolean contains(byte[] addr) {
            if (addr.length != net.length) return false;
            int full = bits / 8, rest = bits % 8;
            for (int i = 0; i < full; i++) if (addr[i] != net[i]) return false;
            if (rest == 0) return true;
            int mask = (0xFF << (8 - rest)) & 0xFF;
            return (addr[full] & mask) == (net[full] & mask);
        }
    }
}
