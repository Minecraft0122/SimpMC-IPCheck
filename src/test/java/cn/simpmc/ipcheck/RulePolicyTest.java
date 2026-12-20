package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.model.RuleType;
import cn.simpmc.ipcheck.rules.RulePolicy;

class RulePolicyTest {
    private static final long NOW = 1_700_000_000_000L;

    private static RuleEntry blacklist(String cidr, String reason, long expiresAt) {
        return new RuleEntry(1L, RuleType.BLACKLIST, cidr, reason, "tester", NOW - 1000L, expiresAt);
    }

    private static RuleEntry whitelist(String cidr) {
        return new RuleEntry(2L, RuleType.WHITELIST, cidr, "-", "tester", NOW - 1000L, 0L);
    }

    private static InetAddress address(String ip) throws UnknownHostException {
        return InetAddress.getByName(ip);
    }

    @Test
    void blocksBlacklistedAddress() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(blacklist("10.0.0.0/8", "abuse", 0L)), false);
        RulePolicy.Result result = policy.evaluate(address("10.1.2.3"), NOW);
        assertFalse(result.allowed());
        assertEquals(RulePolicy.Deny.BLACKLIST, result.deny());
        assertEquals("abuse", result.rule().reason());
        assertTrue(policy.evaluate(address("11.1.2.3"), NOW).allowed());
    }

    @Test
    void prefersTheLongestPrefix() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(
                blacklist("10.0.0.0/8", "wide", 0L),
                blacklist("10.1.0.0/16", "narrow", 0L)), false);
        assertEquals("narrow", policy.evaluate(address("10.1.2.3"), NOW).rule().reason());
        assertEquals("wide", policy.evaluate(address("10.2.2.3"), NOW).rule().reason());
    }

    @Test
    void ignoresExpiredRules() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(blacklist("10.0.0.0/8", "old", NOW - 1L)), false);
        assertTrue(policy.evaluate(address("10.1.2.3"), NOW).allowed());
    }

    @Test
    void whitelistModeRequiresAMatch() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(whitelist("192.168.5.0/24")), true);
        assertTrue(policy.evaluate(address("192.168.5.9"), NOW).allowed());
        RulePolicy.Result denied = policy.evaluate(address("192.168.6.9"), NOW);
        assertFalse(denied.allowed());
        assertEquals(RulePolicy.Deny.WHITELIST, denied.deny());
    }

    @Test
    void blacklistWinsOverWhitelist() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(
                whitelist("192.168.5.0/24"),
                blacklist("192.168.5.7/32", "bad", 0L)), true);
        RulePolicy.Result result = policy.evaluate(address("192.168.5.7"), NOW);
        assertEquals(RulePolicy.Deny.BLACKLIST, result.deny());
    }

    @Test
    void disabledBlacklistIsIgnored() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(blacklist("10.0.0.0/8", "abuse", 0L)), false, false);
        assertTrue(policy.evaluate(address("10.1.2.3"), NOW).allowed());
    }
}
