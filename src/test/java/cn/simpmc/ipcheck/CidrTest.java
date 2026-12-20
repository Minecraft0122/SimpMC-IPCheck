package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.util.Cidr;

class CidrTest {
    @Test
    void matchesInsideAnIpv4Network() {
        Cidr cidr = Cidr.parse("192.168.1.0/24");
        assertEquals("192.168.1.0/24", cidr.text());
        assertTrue(cidr.matches("192.168.1.5"));
        assertTrue(cidr.matches("192.168.1.255"));
        assertFalse(cidr.matches("192.168.2.1"));
        assertFalse(cidr.matches("2001:db8::1"));
    }

    @Test
    void clearsHostBits() {
        assertEquals("10.0.0.0/8", Cidr.parse("10.1.2.3/8").text());
        assertEquals("192.168.0.0/16", Cidr.parse("192.168.9.9/16").text());
    }

    @Test
    void bareAddressBecomesAHostRoute() {
        Cidr cidr = Cidr.parse("1.2.3.4");
        assertEquals(32, cidr.prefix());
        assertTrue(cidr.matches("1.2.3.4"));
        assertFalse(cidr.matches("1.2.3.5"));
    }

    @Test
    void matchesIpv6AndMappedAddresses() {
        Cidr cidr = Cidr.parse("2001:db8::/32");
        assertTrue(cidr.matches("2001:db8:1::1"));
        assertFalse(cidr.matches("2001:db9::1"));

        Cidr mapped = Cidr.parse("192.168.1.0/24");
        assertTrue(mapped.matches("::ffff:192.168.1.9"));
    }

    @Test
    void defaultRouteMatchesEveryIpv4Address() {
        Cidr cidr = Cidr.parse("0.0.0.0/0");
        assertTrue(cidr.matches("8.8.8.8"));
        assertTrue(cidr.matches("255.255.255.255"));
    }

    @Test
    void rejectsInvalidInput() {
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse(""));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("example.com"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("1.2.3.4/33"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("1.2.3.4/abc"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("999.1.1.1"));
    }
}
