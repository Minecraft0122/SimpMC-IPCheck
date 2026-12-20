package cn.simpmc.ipcheck.datacenter;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Built-in map from ASN to the bundled range list. Vendors without a bundled
 * list are still named here, so operators get a readable owner instead of
 * "unknown ASN" and the remote ASN lookups can still block them.
 */
public final class AsnCatalog {
    private static final Map<String, List<Integer>> ASNS_BY_PROVIDER;
    private static final Map<Integer, String> PROVIDER_BY_ASN;
    private static final Map<Integer, String> OWNER_BY_ASN;

    static {
        Map<String, List<Integer>> byProvider = new LinkedHashMap<>();
        byProvider.put("hetzner", List.of(24940, 213230, 34011));
        byProvider.put("ovhcloud", List.of(16276));
        byProvider.put("contabo", List.of(51167));
        byProvider.put("digitalocean", List.of(14061));
        byProvider.put("vultr", List.of(20473, 64515));
        byProvider.put("linode", List.of(63949, 48337));
        byProvider.put("akamai", List.of(20940, 16625, 12222, 32787, 34164, 35994, 31108, 33905));
        byProvider.put("scaleway", List.of(12876));
        byProvider.put("upcloud", List.of(202053));
        byProvider.put("leaseweb", List.of(28753, 60781, 30633));
        byProvider.put("rackspace", List.of(33070, 27357));
        byProvider.put("ibmcloud", List.of(36351));
        byProvider.put("oracle", List.of(31898, 16915, 14544));
        byProvider.put("alibaba", List.of(37963, 45102));
        byProvider.put("tencent", List.of(132203, 45090, 132591, 133478));
        byProvider.put("baidu", List.of(38365, 55967));
        byProvider.put("huawei", List.of(55990, 136907));
        byProvider.put("gcore", List.of(199524, 202160));
        byProvider.put("aws", List.of(16509, 14618));
        byProvider.put("azure", List.of(8075, 8068, 8069, 12076));
        byProvider.put("googlecloud", List.of(396982, 15169));
        byProvider.put("mullvad", List.of(204957));
        byProvider.put("cloudflare", List.of(13335));
        byProvider.put("netease", List.of(45062, 137263, 131659));
        byProvider.put("bytedance", List.of(396986, 138699));
        byProvider.put("ucloud", List.of(135377, 139327));
        byProvider.put("alibaba-cdn", List.of(24429));
        byProvider.put("kingsoft", List.of(59019, 137280));
        byProvider.put("hosting-extra", List.of(
                197540, 8560, 6724, 47583, 53667, 21859, 36352, 40676, 46844, 25820, 63473));
        // 防弹/抗投诉机房，常见于外挂与小号
        byProvider.put("bulletproof", List.of(
                210644, 216246, 9009, 138915, 200651, 25693, 8888, 3214, 9312, 949, 3258, 4785, 6233));
        ASNS_BY_PROVIDER = Map.copyOf(byProvider);

        Map<Integer, String> byAsn = new HashMap<>();
        byProvider.forEach((provider, asns) -> asns.forEach(asn -> byAsn.putIfAbsent(asn, provider)));
        PROVIDER_BY_ASN = Map.copyOf(byAsn);

        Map<Integer, String> owners = new HashMap<>(byAsn);
        owners.put(8075, "Microsoft/Azure");
        owners.put(16509, "Amazon AWS");
        owners.put(14618, "Amazon AWS");
        owners.put(37963, "Alibaba Cloud");
        owners.put(45102, "Alibaba Cloud");
        owners.put(132203, "Tencent Cloud");
        owners.put(45090, "Tencent Cloud");
        owners.put(38365, "Baidu");
        owners.put(55967, "Baidu");
        owners.put(45062, "网易 NetEase");
        owners.put(137263, "网易香港 NetEase HK");
        owners.put(131659, "网易台湾 NetEase TW");
        owners.put(396986, "字节跳动 ByteDance");
        owners.put(138699, "字节跳动 TikTok");
        owners.put(135377, "UCloud 优刻得");
        owners.put(139327, "UCloud 香港");
        owners.put(24429, "淘宝 CDN Alibaba CDN");
        owners.put(132591, "腾讯全球网络 Tencent Global");
        owners.put(133478, "腾讯云北京 Tencent Cloud");
        owners.put(59019, "金山云 Kingsoft Cloud");
        owners.put(137280, "金山云 Kingsoft Cloud");
        owners.put(197540, "netcup");
        owners.put(8560, "IONOS");
        owners.put(6724, "Strato");
        owners.put(47583, "Hostinger");
        owners.put(53667, "FranTech / BuyVM");
        owners.put(21859, "Zenlayer");
        owners.put(36352, "ColoCrossing / HostPapa");
        owners.put(40676, "Psychz Networks");
        owners.put(46844, "Sharktech");
        owners.put(25820, "IT7 / BandwagonHost");
        owners.put(63473, "HostHatch");
        owners.put(210644, "Aeza");
        owners.put(216246, "Aeza (RU)");
        owners.put(9009, "M247");
        owners.put(138915, "Kaopu Cloud 靠谱云");
        owners.put(200651, "FlokiNET");
        owners.put(25693, "Virmach");
        owners.put(8888, "xTom");
        owners.put(3214, "xTom GmbH");
        owners.put(9312, "xTom 香港");
        owners.put(949, "xTom 美国");
        owners.put(3258, "xTom 东京");
        owners.put(4785, "xTom 大阪");
        owners.put(6233, "xTom 圣何塞");
        owners.put(13335, "Cloudflare");
        OWNER_BY_ASN = Map.copyOf(owners);
    }

    private AsnCatalog() {
    }

    public static Optional<String> providerOf(int asn) {
        return Optional.ofNullable(PROVIDER_BY_ASN.get(asn));
    }

    /** Human readable owner of an ASN, including vendors without bundled ranges. */
    public static Optional<String> ownerOf(int asn) {
        return Optional.ofNullable(OWNER_BY_ASN.get(asn));
    }

    public static List<Integer> asnsOf(String provider) {
        return ASNS_BY_PROVIDER.getOrDefault(provider, List.of());
    }

    public static Map<String, List<Integer>> all() {
        return ASNS_BY_PROVIDER;
    }

    /** Resolves the configured ASNs to the providers that ship ranges. */
    public static List<String> providersOf(Collection<Integer> asns) {
        List<String> providers = new ArrayList<>();
        for (Integer asn : asns) {
            providerOf(asn).ifPresent(providers::add);
        }
        return providers;
    }

    /** ASNs the catalog knows nothing about. */
    public static Set<Integer> unknownAsns(Collection<Integer> asns) {
        Set<Integer> unknown = new LinkedHashSet<>();
        for (Integer asn : asns) {
            if (!OWNER_BY_ASN.containsKey(asn)) {
                unknown.add(asn);
            }
        }
        return unknown;
    }

    /** ASNs that only a remote ASN lookup can match, because no ranges ship with them. */
    public static List<Integer> withoutLocalRanges(Collection<Integer> asns) {
        List<Integer> remoteOnly = new ArrayList<>();
        for (Integer asn : asns) {
            if (!PROVIDER_BY_ASN.containsKey(asn)) {
                remoteOnly.add(asn);
            }
        }
        return remoteOnly;
    }
}
