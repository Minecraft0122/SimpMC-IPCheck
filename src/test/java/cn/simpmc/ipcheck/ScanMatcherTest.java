package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.model.RuleType;
import cn.simpmc.ipcheck.rules.DatacenterGuard;
import cn.simpmc.ipcheck.rules.CountryGuard;
import cn.simpmc.ipcheck.rules.LoginCheck;
import cn.simpmc.ipcheck.rules.ReputationGuard;
import cn.simpmc.ipcheck.rules.RulePolicy;
import cn.simpmc.ipcheck.scan.ScanMatcher;

class ScanMatcherTest {
    private static final long NOW = 1_700_000_000_000L;

    private static RulePolicy blacklist(String cidr) {
        return RulePolicy.from(List.of(new RuleEntry(1L, RuleType.BLACKLIST, cidr, "abuse", "tester",
                NOW - 1000L, 0L)), false);
    }

    private static LoginCheck.LoginGuards guards(RulePolicy policy) {
        return new LoginCheck.LoginGuards(policy, DatacenterGuard.none(), ReputationGuard.none(),
                CountryGuard.none());
    }

    @Test
    void reportsTheRegistrationAddress() {
        List<ScanMatcher.Hit> hits = ScanMatcher.evaluate(guards(blacklist("203.0.113.0/24")),
                "203.0.113.9", "198.51.100.7", NOW);
        assertEquals(1, hits.size());
        assertEquals(ScanMatcher.SOURCE_REGISTER, hits.get(0).source());
        assertEquals("203.0.113.9", hits.get(0).ip());
        assertEquals("BLACKLIST", hits.get(0).kind());
        assertTrue(hits.get(0).detail().contains("203.0.113.0/24"));
    }

    @Test
    void reportsTheLastLoginAddress() {
        List<ScanMatcher.Hit> hits = ScanMatcher.evaluate(guards(blacklist("203.0.113.0/24")),
                "198.51.100.7", "203.0.113.9", NOW);
        assertEquals(1, hits.size());
        assertEquals(ScanMatcher.SOURCE_LAST_LOGIN, hits.get(0).source());
    }

    @Test
    void reportsBothAddressesWhenBothViolate() {
        List<ScanMatcher.Hit> hits = ScanMatcher.evaluate(guards(blacklist("203.0.113.0/24")),
                "203.0.113.1", "203.0.113.2", NOW);
        assertEquals(2, hits.size());
    }

    @Test
    void skipsPrivateAndMalformedAddresses() {
        List<ScanMatcher.Hit> hits = ScanMatcher.evaluate(guards(blacklist("0.0.0.0/0")),
                "192.168.1.5", "not-an-ip", NOW);
        assertTrue(hits.isEmpty());
    }

    @Test
    void reportsADatacenterMatchWithItsProvider() {
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(RulePolicy.empty(),
                address -> Optional.of("hetzner"), ReputationGuard.none(), CountryGuard.none());
        List<ScanMatcher.Hit> hits = ScanMatcher.evaluate(guards, "5.9.1.2", null, NOW);
        assertEquals(1, hits.size());
        assertEquals("DATACENTER", hits.get(0).kind());
        // Detail text is presentation-ready, so the brand spelling is used.
        assertEquals("Hetzner", hits.get(0).detail());
    }

    @Test
    void ignoresAnEmptyOrRepeatedRegistrationAddress() {
        List<ScanMatcher.Hit> hits = ScanMatcher.evaluate(guards(blacklist("203.0.113.0/24")), null, null, NOW);
        assertTrue(hits.isEmpty());
        List<ScanMatcher.Hit> repeated = ScanMatcher.evaluate(guards(blacklist("203.0.113.0/24")),
                "203.0.113.9", "203.0.113.9", NOW);
        assertEquals(1, repeated.size());
    }
}
