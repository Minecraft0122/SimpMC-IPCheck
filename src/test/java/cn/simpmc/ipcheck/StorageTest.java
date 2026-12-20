package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import cn.simpmc.ipcheck.model.AuditEntry;
import cn.simpmc.ipcheck.model.GeoCacheEntry;
import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.model.RuleType;
import cn.simpmc.ipcheck.storage.AuditStore;
import cn.simpmc.ipcheck.storage.Database;
import cn.simpmc.ipcheck.storage.GeoCacheStore;
import cn.simpmc.ipcheck.storage.ReputationStore;
import cn.simpmc.ipcheck.storage.FindingStore;
import cn.simpmc.ipcheck.storage.LoginAttemptStore;
import cn.simpmc.ipcheck.storage.RuleStore;

class StorageTest {
    @TempDir
    Path directory;

    private Database database;
    private RuleStore rules;
    private AuditStore audit;
    private GeoCacheStore geoCache;
    private ReputationStore reputation;
    private FindingStore findings;
    private LoginAttemptStore attempts;

    @BeforeEach
    void setUp() throws Exception {
        database = Database.open(directory.resolve("ipcheck.db").toFile());
        rules = new RuleStore(database);
        audit = new AuditStore(database);
        geoCache = new GeoCacheStore(database);
        reputation = new ReputationStore(database);
        findings = new FindingStore(database);
        attempts = new LoginAttemptStore(database);
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void upsertsRemovesAndExpiresRules() {
        rules.add(RuleType.BLACKLIST, "10.0.0.0/8", "first", "tester", 1000L, 0L).join();
        rules.add(RuleType.BLACKLIST, "10.0.0.0/8", "second", "tester", 2000L, 0L).join();

        List<RuleEntry> listed = rules.list().join();
        assertEquals(1, listed.size());
        assertEquals("second", listed.get(0).reason());

        rules.add(RuleType.WHITELIST, "192.168.0.0/16", "-", "tester", 3000L, 4000L).join();
        assertEquals(1, rules.purgeExpired(5000L).join());
        assertEquals(1, rules.list().join().size());

        assertEquals(1, rules.remove(RuleType.BLACKLIST, "10.0.0.0/8").join());
        assertEquals(0, rules.remove(RuleType.BLACKLIST, "10.0.0.0/8").join());
    }

    @Test
    void storesAndPagesAuditEntries() {
        audit.add(1000L, null, "Console", "查看玩家", "Alex", "203.0.113.7").join();
        audit.add(2000L, null, "Console", "查询IP", "203.0.113.7", "count=1").join();

        assertEquals(2, audit.count().join());
        List<AuditEntry> page = audit.page(0, 10).join();
        assertEquals(2, page.size());
        assertEquals("查询IP", page.get(0).action());
        assertEquals(1, audit.purgeBefore(1500L).join());
        assertEquals(1, audit.count().join());
    }

    @Test
    void cachesGeoResponses() {
        geoCache.put("203.0.113.7", "{\"status\":\"success\"}", 1000L).join();
        Optional<GeoCacheEntry> entry = geoCache.get("203.0.113.7").join();
        assertTrue(entry.isPresent());
        assertEquals(1000L, entry.get().fetchedAt());
        assertEquals(1, geoCache.purgeBefore(2000L).join());
        assertTrue(geoCache.get("203.0.113.7").join().isEmpty());
    }

    @Test
    void cachesReputationResponsesPerProvider() {
        reputation.put("203.0.113.7", verdict("iphub", false, false, 0L), 1000L).join();
        reputation.put("203.0.113.7", verdict("proxyradar", false, false, 0L), 2000L).join();
        reputation.put("203.0.113.7", verdict("iphub", true, true, 24940L), 3000L).join();

        var entries = reputation.all().join();
        assertEquals(2, entries.size());
        assertTrue(entries.stream().anyMatch(entry -> entry.result().provider().equals("iphub")
                && entry.result().proxy() && entry.result().hosting()
                && Long.valueOf(24940L).equals(entry.result().asn() == null ? null : entry.result().asn().longValue())
                && entry.fetchedAt() == 3000L));

        assertEquals(1, reputation.purgeBefore(2500L).join());
        assertEquals(1, reputation.all().join().size());
    }

    private static cn.simpmc.ipcheck.reputation.ReputationResult verdict(String provider, boolean proxy,
                                                                       boolean hosting, Long asn) {
        return new cn.simpmc.ipcheck.reputation.ReputationResult(provider, "203.0.113.7", proxy, false,
                hosting, false, false, false, asn == null ? null : asn.intValue(), "-", "-", "-");
    }

    @Test
    void replacesAndPagesScanFindings() {
        findings.replaceAll(List.of(
                new FindingStore.Finding("uuid-1", "Alex", "10.1.1.1", "register", "BLACKLIST", "10.0.0.0/8", 1000L),
                new FindingStore.Finding("uuid-2", "Steve", "5.9.1.2", "last-login", "DATACENTER", "hetzner", 2000L))
                ).join();

        assertEquals(2, findings.count().join());
        List<FindingStore.Finding> page = findings.page(0, 10).join();
        assertEquals(2, page.size());
        assertEquals("Steve", page.get(0).name());
        assertEquals("hetzner", page.get(0).detail());

        findings.replaceAll(List.of(
                new FindingStore.Finding("uuid-1", "Alex", "10.1.1.1", "register", "BLACKLIST", "10.0.0.0/8", 3000L))
                ).join();
        assertEquals(1, findings.count().join());
    }

    @Test
    void recordsLoginAttemptsIncludingBypassedOnes() {
        attempts.add(1000L, "uuid-1", "Alex", "5.9.1.2", "current", "DATACENTER", "hetzner", false).join();
        attempts.add(2000L, "uuid-2", "Steve", "203.0.113.9", "register", "BLACKLIST", "203.0.113.0/24", true)
                .join();

        assertEquals(2, attempts.count().join());
        List<LoginAttemptStore.Attempt> page = attempts.page(0, 10).join();
        assertEquals("Steve", page.get(0).name());
        assertTrue(page.get(0).bypassed());
        assertFalse(page.get(1).bypassed());

        assertEquals(1, attempts.purgeBefore(1500L).join());
        assertEquals(1, attempts.count().join());
    }
}
