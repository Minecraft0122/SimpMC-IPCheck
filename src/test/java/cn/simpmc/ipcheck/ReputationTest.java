package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.reputation.IpHubProvider;
import cn.simpmc.ipcheck.reputation.CloudflareAsnProvider;
import cn.simpmc.ipcheck.reputation.IpInfoProvider;
import cn.simpmc.ipcheck.reputation.IsProxyIpProvider;
import cn.simpmc.ipcheck.reputation.ProxyCheckProvider;
import cn.simpmc.ipcheck.reputation.ProxyRadarProvider;
import cn.simpmc.ipcheck.reputation.ReputationPolicy;
import cn.simpmc.ipcheck.reputation.ReputationResult;

class ReputationTest {
    private static ReputationResult result(boolean proxy, boolean vpn, boolean hosting, boolean tor,
                                           boolean publicProxy, Integer asn) {
        return new ReputationResult("test", "203.0.113.7", proxy, vpn, hosting, tor, publicProxy, false,
                asn, "-", "-", "-");
    }

    @Test
    void parsesAnIphubHostingVerdict() {
        String payload = """
                {"hostname":"x","ip":"8.8.8.8","asn":15169,"isp":"GOOGLE","countryCode":"US",
                 "block":1,"blockReason":"Hosting, proxy or bad IP"}""";
        Optional<ReputationResult> parsed = new IpHubProvider("key").parse("8.8.8.8", payload);
        assertTrue(parsed.isPresent());
        assertTrue(parsed.get().proxy());
        assertTrue(parsed.get().hosting());
        assertEquals(15169, parsed.get().asn());
        assertEquals("US", parsed.get().countryCode());
    }

    @Test
    void treatsAnIphubZeroBlockAsResidential() {
        String payload = "{\"ip\":\"1.2.3.4\",\"block\":0,\"asn\":123}";
        ReputationResult parsed = new IpHubProvider("key").parse("1.2.3.4", payload).orElseThrow();
        assertFalse(parsed.proxy());
        assertFalse(parsed.hosting());
    }

    @Test
    void parsesAProxyRadarVerdict() {
        String payload = """
                {"status":"success","ip":"8.8.8.8","proxy":1,
                 "flags":{"vpn":false,"hosting":true,"tor":false,"public_proxy":false,"known_bot":false},
                 "enrichment":{
                   "location":{"status":"available","country_code":"US"},
                   "network":{"status":"available","asn":15169,"organization":"GOOGLE"},
                   "risk":{"status":"available","score":30,"level":"elevated"}}}""";
        ReputationResult parsed = new ProxyRadarProvider("key").parse("8.8.8.8", payload).orElseThrow();
        assertTrue(parsed.proxy());
        assertTrue(parsed.hosting());
        assertFalse(parsed.vpn());
        assertEquals(15169, parsed.asn());
        assertEquals("elevated/30", parsed.detail());
    }

    @Test
    void ignoresFailedOrBrokenResponses() {
        assertTrue(new ProxyRadarProvider("key").parse("1.2.3.4", "{\"status\":\"error\"}").isEmpty());
        assertTrue(new ProxyRadarProvider("key").parse("1.2.3.4", "not json").isEmpty());
        assertTrue(new IpHubProvider("key").parse("1.2.3.4", "").isEmpty());
    }

    @Test
    void parsesACloudflareAsnLookup() {
        String payload = """
                {"result":{"ip":{"asn":"15169","asnLocation":"US","asnName":"GOOGLE",
                 "asnOrgName":"Google LLC","ip":"8.8.8.8","ipVersion":"IPv4",
                 "location":"GB","locationName":"United Kingdom"}},"success":true}""";
        ReputationResult parsed = new CloudflareAsnProvider("token").parse("8.8.8.8", payload).orElseThrow();
        assertEquals(15169, parsed.asn());
        assertEquals("Google LLC", parsed.organization());
        assertEquals("GOOGLE", parsed.detail());
        assertFalse(parsed.proxy());
    }

    @Test
    void ignoresAFailedCloudflareLookup() {
        assertTrue(new CloudflareAsnProvider("token")
                .parse("8.8.8.8", "{\"success\":false,\"errors\":[{\"code\":1000}]}").isEmpty());
    }

    @Test
    void parsesAProxycheckVerdict() {
        String payload = """
                {"status":"ok","ip":"37.60.48.2",
                 "network":{"asn":"AS9009","range":"37.60.48.0/24","hostname":null,
                            "provider":"M247","organisation":"M247","type":"Hosting"},
                 "location":{"country_code":"GB"},
                 "detections":{"anonymous":true,"proxy":true,"vpn":true,"tor":false,"hosting":true,
                               "scraper":false,"compromised":false},
                 "risk":66}""";
        ReputationResult parsed = new ProxyCheckProvider("key").parse("37.60.48.2", payload).orElseThrow();
        assertTrue(parsed.proxy());
        assertTrue(parsed.vpn());
        assertTrue(parsed.hosting());
        assertEquals(9009, parsed.asn());
        assertEquals("proxy", parsed.detail());
    }

    @Test
    void ignoresAProxycheckError() {
        assertTrue(new ProxyCheckProvider("key")
                .parse("1.2.3.4", "{\"status\":\"error\",\"message\":\"No valid IP addresses\"}").isEmpty());
    }

    @Test
    void parsesAnIsProxyIpVerdict() {
        ReputationResult proxy = new IsProxyIpProvider("key")
                .parse("79.111.119.213", "{\"status\":\"success\",\"ip\":\"79.111.119.213\",\"proxy\":1}")
                .orElseThrow();
        assertTrue(proxy.proxy());
        assertEquals("proxy", proxy.detail());

        ReputationResult clean = new IsProxyIpProvider("key")
                .parse("1.1.1.1", "{\"status\":\"success\",\"ip\":\"1.1.1.1\",\"proxy\":0}")
                .orElseThrow();
        assertFalse(clean.proxy());
        assertEquals("clean", clean.detail());
    }

    @Test
    void parsesIpInfoWithAPrivacyPlan() {
        String payload = """
                {"ip":"203.0.113.7","country":"US","org":"AS15169 Google LLC",
                 "asn":{"asn":"AS15169","name":"Google LLC","type":"hosting"},
                 "privacy":{"vpn":false,"proxy":false,"tor":false,"relay":false,"hosting":true,"service":""}}""";
        ReputationResult parsed = new IpInfoProvider("token", IpInfoProvider.Plan.FULL)
                .parse("203.0.113.7", payload).orElseThrow();
        assertTrue(parsed.hosting());
        assertFalse(parsed.vpn());
        assertEquals(15169, parsed.asn());
        assertEquals("hosting", parsed.detail());
    }

    @Test
    void parsesIpInfoLiteWithoutPrivacyFields() {
        String payload = """
                {"ip":"203.0.113.7","country":"US","org":"AS15169 Google LLC"}""";
        ReputationResult parsed = new IpInfoProvider("token", IpInfoProvider.Plan.LITE)
                .parse("203.0.113.7", payload).orElseThrow();
        assertFalse(parsed.hosting());
        assertFalse(parsed.proxy());
        assertEquals(15169, parsed.asn());
        assertEquals("lite", parsed.detail());
    }

    @Test
    void blocksTheConfiguredSignals() {
        ReputationPolicy policy = ReputationPolicy.of(true, true, false, true, true, List.of(24940));
        assertEquals(Optional.of("Tor"), policy.denyReason(result(false, false, false, true, false, null)));
        assertEquals(Optional.of("VPN"), policy.denyReason(result(false, true, false, false, false, null)));
        assertEquals(Optional.of("proxy"), policy.denyReason(result(true, false, false, false, false, null)));
        assertEquals(Optional.of("ASN 24940"),
                policy.denyReason(result(false, false, false, false, false, 24940)));
        assertEquals(Optional.empty(), policy.denyReason(result(false, false, false, false, false, 1234)));
    }

    @Test
    void hostingIsAllowedUnlessConfigured() {
        ReputationPolicy policy = ReputationPolicy.of(true, true, false, true, true, List.of());
        assertTrue(policy.denyReason(result(false, false, true, false, false, null)).isEmpty());
        ReputationPolicy strict = ReputationPolicy.of(true, true, true, true, true, List.of());
        assertEquals(Optional.of("hosting"),
                strict.denyReason(result(false, false, true, false, false, null)));
    }

    @Test
    void torTakesPrecedenceOverOtherFlags() {
        ReputationPolicy policy = ReputationPolicy.of(true, true, true, true, true, List.of(24940));
        assertEquals(Optional.of("Tor"),
                policy.denyReason(result(true, true, true, true, true, 24940)));
    }

    @Test
    void singleSourceBlocksByDefault() {
        ReputationPolicy policy = ReputationPolicy.of(true, true, true, true, true, List.of());
        var verdict = policy.evaluate(List.of(
                new ReputationResult("iphub", "203.0.113.7", true, false, true, false, false, false,
                        null, "-", "-", "proxy"))).orElseThrow();
        assertEquals(1, verdict.confirmations());
        assertEquals("iphub", verdict.provider());
    }

    @Test
    void quorumRequiresAgreement() {
        ReputationPolicy policy = ReputationPolicy.of(true, true, true, true, true, List.of(), 2);
        ReputationResult first = new ReputationResult("iphub", "203.0.113.7", true, false, true, false,
                false, false, null, "-", "-", "proxy");
        ReputationResult second = new ReputationResult("proxyradar", "203.0.113.7", false, true, false,
                false, false, false, null, "-", "-", "VPN");

        assertTrue(policy.evaluate(List.of(first)).isEmpty());
        var verdict = policy.evaluate(List.of(first, second)).orElseThrow();
        assertEquals(2, verdict.confirmations());
    }

    @Test
    void quorumCountsEachProviderOnce() {
        ReputationPolicy policy = ReputationPolicy.of(true, true, true, true, true, List.of(), 2);
        ReputationResult first = new ReputationResult("iphub", "203.0.113.7", true, false, true, false,
                false, false, null, "-", "-", "proxy");
        ReputationResult duplicate = new ReputationResult("iphub", "203.0.113.7", true, true, true, false,
                false, false, null, "-", "-", "VPN");
        assertTrue(policy.evaluate(List.of(first, duplicate)).isEmpty());
    }
}
