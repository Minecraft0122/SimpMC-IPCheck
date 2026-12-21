package cn.simpmc.ipcheck.util;

import java.util.Locale;
import java.util.Map;

/**
 * Presentation names for the identifiers used in config and storage. Players and
 * staff see "Hetzner" / "IPHub" instead of the lowercase keys.
 */
public final class DisplayNames {
    private static final Map<String, String> NAMES = Map.ofEntries(
            // proxy / ASN channels
            Map.entry("iphub", "IPHub"),
            Map.entry("proxyradar", "ProxyRadar"),
            Map.entry("proxycheck", "ProxyCheck"),
            Map.entry("isproxyip", "IsProxyIP"),
            Map.entry("ipinfo", "IPinfo"),
            Map.entry("cloudflare-asn", "Cloudflare ASN"),
            // cloud and hosting ranges
            Map.entry("tor", "TOR"),
            Map.entry("mullvad", "Mullvad"),
            Map.entry("hetzner", "Hetzner"),
            Map.entry("ovhcloud", "OVHcloud"),
            Map.entry("contabo", "Contabo"),
            Map.entry("digitalocean", "DigitalOcean"),
            Map.entry("vultr", "Vultr"),
            Map.entry("linode", "Linode"),
            Map.entry("scaleway", "Scaleway"),
            Map.entry("upcloud", "UpCloud"),
            Map.entry("leaseweb", "Leaseweb"),
            Map.entry("rackspace", "Rackspace"),
            Map.entry("ibmcloud", "IBM Cloud"),
            Map.entry("oracle", "Oracle"),
            Map.entry("alibaba", "Alibaba Cloud"),
            Map.entry("tencent", "Tencent Cloud"),
            Map.entry("baidu", "Baidu"),
            Map.entry("netease", "NetEase"),
            Map.entry("bytedance", "ByteDance"),
            Map.entry("ucloud", "UCloud"),
            Map.entry("alibaba-cdn", "Alibaba CDN"),
            Map.entry("kingsoft", "Kingsoft Cloud"),
            Map.entry("huawei", "Huawei Cloud"),
            Map.entry("gcore", "Gcore"),
            Map.entry("aws", "AWS"),
            Map.entry("azure", "Azure"),
            Map.entry("googlecloud", "Google Cloud"),
            Map.entry("googleservices", "Google"),
            Map.entry("cloudflare", "Cloudflare"),
            Map.entry("jdcloud", "JD Cloud"),
            Map.entry("akamai", "Akamai"),
            Map.entry("hosting-extra", "Hosting"),
            Map.entry("bulletproof", "Bulletproof"));

    private DisplayNames() {
    }

    /** @return the brand spelling when known, otherwise the identifier with a capital letter */
    public static String of(String id) {
        if (id == null || id.isBlank()) {
            return "-";
        }
        String known = NAMES.get(id.trim().toLowerCase(Locale.ROOT));
        if (known != null) {
            return known;
        }
        String value = id.trim();
        return Character.toUpperCase(value.charAt(0)) + value.substring(1);
    }
}
