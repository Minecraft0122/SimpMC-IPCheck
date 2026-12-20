package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.model.RuleType;
import cn.simpmc.ipcheck.rules.CountryGuard;
import cn.simpmc.ipcheck.rules.DatacenterGuard;
import cn.simpmc.ipcheck.rules.LoginCheck;
import cn.simpmc.ipcheck.rules.ReputationGuard;
import cn.simpmc.ipcheck.rules.RulePolicy;

class LoginCheckTest {
    private static final long NOW = 1_700_000_000_000L;
    private static final DatacenterGuard NO_DATACENTER = DatacenterGuard.none();
    private static final ReputationGuard NO_REPUTATION = ReputationGuard.none();
    private static final CountryGuard NO_COUNTRY = CountryGuard.none();

    private static RuleEntry rule(RuleType type, String cidr, String reason) {
        return new RuleEntry(1L, type, cidr, reason, "tester", NOW - 1000L, 0L);
    }

    private static InetAddress address(String ip) throws Exception {
        return InetAddress.getByName(ip);
    }

    private static DatacenterGuard guardFor(String provider, String... addresses) {
        List<String> matched = List.of(addresses);
        return address -> matched.contains(address.getHostAddress())
                ? Optional.of(provider)
                : Optional.empty();
    }

    private static ReputationGuard reputationFor(String provider, String reason, String... addresses) {
        List<String> matched = List.of(addresses);
        return address -> matched.contains(address.getHostAddress())
                ? Optional.of(new ReputationGuard.ReputationVerdict(provider, reason))
                : Optional.empty();
    }

    private static CountryGuard countryFor(String country, String... addresses) {
        List<String> matched = List.of(addresses);
        return address -> matched.contains(address.getHostAddress())
                ? Optional.of(country)
                : Optional.empty();
    }

    private static LoginCheck.LoginGuards guards(RulePolicy policy) {
        return new LoginCheck.LoginGuards(policy, NO_DATACENTER, NO_REPUTATION, NO_COUNTRY);
    }

    @Test
    void blocksANonCompliantCurrentAddress() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.BLACKLIST, "203.0.113.0/24", "abuse")), false);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards(policy), address("203.0.113.9"),
                Optional.empty(), true, NOW);
        assertFalse(decision.allowed());
        assertFalse(decision.historical());
        assertEquals("203.0.113.9", decision.blockedIp());
        assertEquals("abuse", decision.rule().reason());
    }

    @Test
    void blocksWhenTheRegistrationAddressIsNoLongerAllowed() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.BLACKLIST, "203.0.113.0/24", "old abuse")), false);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards(policy), address("198.51.100.7"),
                Optional.of("203.0.113.9"), true, NOW);
        assertFalse(decision.allowed());
        assertTrue(decision.historical());
        assertEquals("203.0.113.9", decision.blockedIp());
    }

    @Test
    void allowsWhenBothAddressesPass() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.BLACKLIST, "203.0.113.0/24", "abuse")), false);
        assertTrue(LoginCheck.evaluate(guards(policy), address("198.51.100.7"),
                Optional.of("198.51.100.9"), true, NOW).allowed());
    }

    @Test
    void skipsTheHistoryCheckWhenDisabled() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.BLACKLIST, "203.0.113.0/24", "abuse")), false);
        assertTrue(LoginCheck.evaluate(guards(policy), address("198.51.100.7"),
                Optional.of("203.0.113.9"), false, NOW).allowed());
    }

    @Test
    void appliesWhitelistModeToTheRegistrationAddress() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.WHITELIST, "192.168.5.0/24", "-")), true);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards(policy), address("192.168.5.10"),
                Optional.of("203.0.113.4"), true, NOW);
        assertFalse(decision.allowed());
        assertTrue(decision.historical());
        assertEquals(RulePolicy.Deny.WHITELIST, decision.deny());
    }

    @Test
    void ignoresMalformedRegistrationAddresses() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.BLACKLIST, "203.0.113.0/24", "abuse")), false);
        assertTrue(LoginCheck.evaluate(guards(policy), address("198.51.100.7"),
                Optional.of("not-an-ip"), true, NOW).allowed());
    }

    @Test
    void blocksADatacenterAddress() throws Exception {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(),
                guardFor("hetzner", "5.9.1.2"), NO_REPUTATION, NO_COUNTRY);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("5.9.1.2"), Optional.empty(), true, NOW);
        assertFalse(decision.allowed());
        assertEquals(RulePolicy.Deny.DATACENTER, decision.deny());
        assertEquals("hetzner", decision.provider());
        assertFalse(decision.historical());
    }

    @Test
    void blocksWhenTheRegistrationAddressWasADatacenter() throws Exception {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(),
                guardFor("digitalocean", "203.0.113.50"), NO_REPUTATION, NO_COUNTRY);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("198.51.100.7"),
                Optional.of("203.0.113.50"), true, NOW);
        assertFalse(decision.allowed());
        assertEquals(RulePolicy.Deny.DATACENTER, decision.deny());
        assertTrue(decision.historical());
        assertEquals("203.0.113.50", decision.blockedIp());
    }

    @Test
    void blocksACachedReputationVerdict() throws Exception {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(), NO_DATACENTER,
                reputationFor("iphub", "proxy", "203.0.113.7"), NO_COUNTRY);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("203.0.113.7"),
                Optional.empty(), true, NOW);
        assertFalse(decision.allowed());
        assertEquals(RulePolicy.Deny.REPUTATION, decision.deny());
        assertEquals("iphub", decision.provider());
        assertEquals("proxy", decision.reason());
    }

    @Test
    void blocksWhenTheRegistrationAddressHasABadReputation() throws Exception {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(), NO_DATACENTER,
                reputationFor("proxyradar", "VPN", "203.0.113.50"), NO_COUNTRY);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("198.51.100.7"),
                Optional.of("203.0.113.50"), true, NOW);
        assertFalse(decision.allowed());
        assertTrue(decision.historical());
        assertEquals("proxyradar", decision.provider());
    }

    @Test
    void rulesTakePrecedenceOverOtherSignals() throws Exception {
        RulePolicy policy = RulePolicy.from(List.of(rule(RuleType.BLACKLIST, "5.9.0.0/16", "manual")), false);
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(policy,
                guardFor("hetzner", "5.9.1.2"), reputationFor("iphub", "proxy", "5.9.1.2"), NO_COUNTRY);
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("5.9.1.2"), Optional.empty(), true, NOW);
        assertEquals(RulePolicy.Deny.BLACKLIST, decision.deny());
        assertEquals("manual", decision.rule().reason());
    }

    @Test
    void blocksAForeignCountry() throws Exception {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(), NO_DATACENTER,
                NO_REPUTATION, countryFor("US", "203.0.113.9"));
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("203.0.113.9"),
                Optional.empty(), true, NOW);
        assertFalse(decision.allowed());
        assertEquals(RulePolicy.Deny.COUNTRY, decision.deny());
        assertEquals("US", decision.provider());
    }

    @Test
    void blocksWhenTheRegistrationAddressIsForeign() throws Exception {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(), NO_DATACENTER,
                NO_REPUTATION, countryFor("未知", "203.0.113.50"));
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address("198.51.100.7"),
                Optional.of("203.0.113.50"), true, NOW);
        assertFalse(decision.allowed());
        assertTrue(decision.historical());
        assertEquals(RulePolicy.Deny.COUNTRY, decision.deny());
    }
}