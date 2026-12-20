package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.util.IpUtil;

class IpUtilTest {
    @Test
    void normalizesMappedIpv4() {
        assertEquals("192.168.1.1", IpUtil.normalize("::ffff:192.168.1.1"));
        assertEquals("192.168.1.1", IpUtil.normalize("192.168.1.1"));
    }

    @Test
    void buildsSubnetPatternsForOctetBoundaries() {
        assertEquals("192.168.1.", IpUtil.subnetPattern("192.168.1.77", 24));
        assertEquals("192.168.", IpUtil.subnetPattern("192.168.9.9", 16));
        assertNull(IpUtil.subnetPattern("192.168.1.1", 20));
        assertNull(IpUtil.subnetPattern("2001:db8::1", 64));
    }

    @Test
    void detectsPrivateRanges() {
        assertTrue(IpUtil.isPrivate(IpUtil.parse("10.1.2.3")));
        assertTrue(IpUtil.isPrivate(IpUtil.parse("172.16.0.1")));
        assertTrue(IpUtil.isPrivate(IpUtil.parse("127.0.0.1")));
        assertTrue(IpUtil.isPrivate(IpUtil.parse("fd00::1")));
        assertFalse(IpUtil.isPrivate(IpUtil.parse("8.8.8.8")));
        assertFalse(IpUtil.isPrivate(IpUtil.parse("2001:db8::1")));
    }
}
