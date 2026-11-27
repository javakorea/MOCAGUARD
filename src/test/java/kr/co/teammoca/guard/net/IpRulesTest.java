package kr.co.teammoca.guard.net;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class IpRulesTest {

    @Test
    void cidrMatching() {
        IpRules r = new IpRules(List.of("10.0.0.0/8", "192.168.1.0/24", "172.16.0.0/12", "::1/128", "203.0.113.7"));
        assertTrue(r.allows("10.20.30.40"));
        assertTrue(r.allows("192.168.1.250"));
        assertFalse(r.allows("192.168.2.1"));
        assertTrue(r.allows("172.31.255.255"));
        assertFalse(r.allows("172.32.0.1"));
        assertTrue(r.allows("203.0.113.7"));
        assertFalse(r.allows("203.0.113.8"));
        assertTrue(r.allows("::1"));
        assertFalse(r.allows("8.8.8.8"));
        assertFalse(r.allows("not-an-ip.invalid"));
    }
}
