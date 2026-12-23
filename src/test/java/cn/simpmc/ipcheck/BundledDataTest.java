package cn.simpmc.ipcheck;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.country.CountryDatabase;
import cn.simpmc.ipcheck.datacenter.DatacenterDatabase;
import cn.simpmc.ipcheck.util.IpUtil;

/** Guards the committed CIDR snapshot against accidental corruption. */
class BundledDataTest {
    private static final Path DATA = Path.of("src", "main", "resources", "datacenter");

    @Test
    void loadsTheBundledListsAndMatchesKnownRanges() throws Exception {
        DatacenterDatabase.Builder builder = DatacenterDatabase.builder();
        for (String line : Files.readAllLines(DATA.resolve("index.txt"), UTF_8)) {
            String provider = line.replace("\uFEFF", "").trim();
            if (provider.isEmpty() || provider.startsWith("#")) {
                continue;
            }
            builder.addAll(provider, Files.readAllLines(DATA.resolve(provider + ".txt"), UTF_8));
        }
        DatacenterDatabase database = builder.build();

        assertTrue(database.providers().size() >= 65, "expected the full bundled provider set");
        // Ranges overlap between providers (a Tor exit can sit on Hetzner), so
        // assert the attribution instead of "whichever matched first".
        assertEquals(Optional.of("hetzner"),
                database.blockedProvider(IpUtil.parse("5.9.0.1"), java.util.List.of("hetzner")));
        assertEquals(Optional.of("tor"),
                database.blockedProvider(IpUtil.parse("2.29.201.23"), java.util.List.of("tor")));
        assertEquals(Optional.of("aws"),
                database.blockedProvider(IpUtil.parse("52.94.76.1"), java.util.List.of("aws")));
        assertEquals(Optional.of("googleservices"),
                database.blockedProvider(IpUtil.parse("8.8.8.8"), java.util.List.of("googleservices")));
        assertTrue(database.providerOf(IpUtil.parse("192.0.2.123")).isEmpty());

        // Cloudflare edge and the JD Cloud China network come from Cloudflare's API.
        assertEquals(Optional.of("cloudflare"),
                database.blockedProvider(IpUtil.parse("104.16.0.1"), java.util.List.of("cloudflare")));
        assertEquals(Optional.of("jdcloud"),
                database.blockedProvider(IpUtil.parse("14.204.96.230"), java.util.List.of("jdcloud")));
        assertEquals(Optional.of("baidu"),
                database.blockedProvider(IpUtil.parse("106.12.1.1"), java.util.List.of("baidu")));
        // NetEase / ByteDance come from RIPEstat BGP data, not the CC0 dataset.
        assertEquals(Optional.of("netease"),
                database.blockedProvider(IpUtil.parse("45.253.224.1"), java.util.List.of("netease")));
        // NetEase Hong Kong (AS137263) and Taiwan (AS131659) ranges are included too.
        assertEquals(Optional.of("netease"),
                database.blockedProvider(IpUtil.parse("103.124.252.1"), java.util.List.of("netease")));
        assertEquals(Optional.of("bytedance"),
                database.blockedProvider(IpUtil.parse("71.18.16.1"), java.util.List.of("bytedance")));
        assertEquals(Optional.of("ucloud"),
                database.blockedProvider(IpUtil.parse("101.237.228.1"), java.util.List.of("ucloud")));
        String firstBulletproof = Files.readAllLines(DATA.resolve("bulletproof.txt"), UTF_8).get(0);
        assertEquals(Optional.of("bulletproof"), database.blockedProvider(
                IpUtil.parse(firstBulletproof.substring(0, firstBulletproof.indexOf('/'))),
                java.util.List.of("bulletproof")));        String firstKingsoft = Files.readAllLines(DATA.resolve("kingsoft.txt"), UTF_8).get(0);
        assertEquals(Optional.of("kingsoft"), database.blockedProvider(
                IpUtil.parse(firstKingsoft.substring(0, firstKingsoft.indexOf('/'))),
                java.util.List.of("kingsoft")));
        String firstHosting = Files.readAllLines(DATA.resolve("hosting-extra.txt"), UTF_8).get(0);
        assertEquals(Optional.of("hosting-extra"), database.blockedProvider(
                IpUtil.parse(firstHosting.substring(0, firstHosting.indexOf('/'))),
                java.util.List.of("hosting-extra")));
        String firstCdnRange = Files.readAllLines(DATA.resolve("alibaba-cdn.txt"), UTF_8).get(0);
        assertEquals(Optional.of("alibaba-cdn"), database.blockedProvider(
                IpUtil.parse(firstCdnRange.substring(0, firstCdnRange.indexOf('/'))),
                java.util.List.of("alibaba-cdn")));
    }

    @Test
    void loadsTheBundledCountryLists() throws Exception {
        Path dir = DATA.resolveSibling("country");
        Map<String, List<String>> ranges = new LinkedHashMap<>();
        try (java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(
                new java.util.zip.GZIPInputStream(Files.newInputStream(dir.resolve("all.txt.gz"))), UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                int split = line.lastIndexOf(' ');
                if (split <= 0) {
                    continue;
                }
                ranges.computeIfAbsent(line.substring(split + 1).trim(), key -> new ArrayList<>())
                        .add(line.substring(0, split).trim());
            }
        }
        CountryDatabase database = CountryDatabase.from(ranges);

        assertTrue(database.countries().size() >= 200, "expected a full country list, got "
                + database.countries().size());
        assertTrue(database.countries().containsAll(List.of("CN", "HK", "MO", "TW", "US", "JP", "DE")));
        String firstCnRange = ranges.get("CN").get(0);
        String firstCnIp = firstCnRange.substring(0, firstCnRange.indexOf('/'));
        assertEquals(Optional.of("CN"), database.countryOf(IpUtil.parse(firstCnIp)));
        assertEquals(Optional.of("US"), database.countryOf(IpUtil.parse("8.8.8.8")));
    }
}
