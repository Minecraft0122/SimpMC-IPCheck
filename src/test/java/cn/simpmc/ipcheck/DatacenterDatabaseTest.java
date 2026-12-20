package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.datacenter.AsnCatalog;
import cn.simpmc.ipcheck.datacenter.DatacenterDatabase;
import cn.simpmc.ipcheck.util.IpUtil;

class DatacenterDatabaseTest {
    private static DatacenterDatabase database() {
        return DatacenterDatabase.builder()
                .add("hetzner", "5.9.0.0/16")
                .add("hetzner", "2001:db8::/32")
                .add("aws", "52.0.0.0/8")
                .add("digitalocean", "203.0.113.0/24")
                .build();
    }

    @Test
    void matchesIpv4AndIpv6Ranges() {
        DatacenterDatabase database = database();
        assertEquals(Optional.of("hetzner"), database.providerOf(IpUtil.parse("5.9.1.2")));
        assertTrue(database.providerOf(IpUtil.parse("5.10.0.1")).isEmpty());
        assertEquals(Optional.of("hetzner"), database.providerOf(IpUtil.parse("2001:db8:1::1")));
        assertTrue(database.providerOf(IpUtil.parse("2001:db9::1")).isEmpty());
    }

    @Test
    void onlyReportsBlockedProviders() {
        DatacenterDatabase database = database();
        assertTrue(database.blockedProvider(IpUtil.parse("5.9.1.2"), List.of("aws")).isEmpty());
        assertEquals(Optional.of("hetzner"),
                database.blockedProvider(IpUtil.parse("5.9.1.2"), List.of("hetzner")));
        assertEquals(Optional.of("aws"),
                database.blockedProvider(IpUtil.parse("52.1.1.1"), List.of("hetzner", "aws")));
    }

    @Test
    void keepsOverlappingProvidersAttributable() {
        DatacenterDatabase database = DatacenterDatabase.builder()
                .add("hetzner", "5.9.0.0/16")
                .add("aws", "5.9.0.0/24")
                .build();
        assertEquals(Optional.of("hetzner"),
                database.blockedProvider(IpUtil.parse("5.9.0.5"), List.of("hetzner")));
        assertEquals(Optional.of("aws"),
                database.blockedProvider(IpUtil.parse("5.9.0.5"), List.of("aws")));
    }

    @Test
    void mergesAdjacentRanges() {
        DatacenterDatabase database = DatacenterDatabase.builder()
                .add("tor", "10.0.0.0/24")
                .add("tor", "10.0.1.0/24")
                .add("tor", "10.0.2.0/24")
                .build();
        assertEquals(1, database.rangeCount());
        assertEquals(Optional.of("tor"), database.providerOf(IpUtil.parse("10.0.1.200")));
    }

    @Test
    void ignoresBrokenLines() {
        DatacenterDatabase database = DatacenterDatabase.builder()
                .add("tor", "not-a-cidr")
                .add("tor", "# comment")
                .add("tor", "10.0.0.0/33")
                .add("tor", "10.1.0.0/16")
                .build();
        assertEquals(1, database.rangeCount());
    }

    @Test
    void resolvesAsnToProvider() {
        assertEquals(Optional.of("hetzner"), AsnCatalog.providerOf(24940));
        assertEquals(Optional.of("digitalocean"), AsnCatalog.providerOf(14061));
        assertTrue(AsnCatalog.providerOf(64500).isEmpty());
        assertEquals(List.of("hetzner", "scaleway"), AsnCatalog.providersOf(List.of(24940, 12876)));
        assertEquals(java.util.Set.of(64500), AsnCatalog.unknownAsns(List.of(24940, 64500)));
    }

    @Test
    void namesVendorsWithoutBundledRanges() {
        assertEquals(Optional.of("网易 NetEase"), AsnCatalog.ownerOf(45062));
        assertEquals(Optional.of("字节跳动 ByteDance"), AsnCatalog.ownerOf(396986));
        assertEquals(Optional.of("netease"), AsnCatalog.providerOf(45062));
        assertEquals(Optional.of("netease"), AsnCatalog.providerOf(137263));
        assertEquals(Optional.of("netease"), AsnCatalog.providerOf(131659));
        assertEquals(Optional.of("bytedance"), AsnCatalog.providerOf(138699));
        assertEquals(Optional.of("azure"), AsnCatalog.providerOf(8068));
        assertEquals(Optional.of("azure"), AsnCatalog.providerOf(12076));
        assertEquals(Optional.of("ucloud"), AsnCatalog.providerOf(135377));
        assertEquals(Optional.of("ucloud"), AsnCatalog.providerOf(139327));
        assertEquals(Optional.of("alibaba-cdn"), AsnCatalog.providerOf(24429));
        assertEquals(Optional.of("tencent"), AsnCatalog.providerOf(132591));
        assertEquals(Optional.of("tencent"), AsnCatalog.providerOf(133478));
        assertEquals(Optional.of("kingsoft"), AsnCatalog.providerOf(59019));
        assertEquals(Optional.of("hosting-extra"), AsnCatalog.providerOf(47583));
        assertEquals(Optional.of("hosting-extra"), AsnCatalog.providerOf(197540));
        assertEquals(Optional.of("bulletproof"), AsnCatalog.providerOf(210644));
        assertEquals(Optional.of("bulletproof"), AsnCatalog.providerOf(9009));
        assertEquals(Optional.of("bulletproof"), AsnCatalog.providerOf(138915));
        assertTrue(AsnCatalog.withoutLocalRanges(List.of(37963, 45062, 396986)).isEmpty());
        assertEquals(List.of(64500), AsnCatalog.withoutLocalRanges(List.of(64500)));
        assertTrue(AsnCatalog.unknownAsns(List.of(45062, 64500)).contains(64500));
    }
}
