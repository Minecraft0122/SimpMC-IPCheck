package cn.simpmc.ipcheck.config;

import java.util.LinkedHashSet;
import org.bukkit.configuration.file.FileConfiguration;

/** Immutable snapshot of config.yml. */
public record IpCheckConfig(String databaseFile, boolean checkRegistrationIp, Alts alts,
                            boolean blacklistEnabled, boolean whitelistEnabled, Builtin builtin,
                            java.util.List<Integer> blockAsns,
                            Reputation reputation, Country country, Audit audit, Geo geo,
                            Registration registration, Enforcement enforcement, String consoleName) {

    public static final String DEFAULT_ENDPOINT =
            "http://ip-api.com/json/%ip%?fields=status,country,regionName,city,isp,as,proxy,hosting,query";

    public record Alts(boolean alertEnabled, int alertThreshold, boolean alertConsole) {
    }

    public record Audit(boolean enabled, int retentionDays, boolean recordAttempts) {
    }

    /** Blocks non-compliant IPs from registering a new AuthMe account. */
    public record Registration(boolean blockNoncompliant) {
    }

    /**
     * Per-context switches: which kinds of violation block a login and which
     * block a registration. Hosting covers both the API hosting flag and the
     * bundled datacenter / IDC range lists.
     */
    public record Checks(boolean proxy, boolean publicProxy, boolean vpn, boolean hosting, boolean tor,
                         boolean country) {
        public static final Checks ALL = new Checks(true, true, true, true, true, true);
    }

    public record Enforcement(Checks login, Checks register) {
    }

    /**
     * The bundled offline range lists: the default query channel that needs no
     * network access. "datacenter" was its old config name, still accepted.
     */
    public record Builtin(boolean enabled, java.util.List<String> blockProviders, Update update) {
        public record Update(boolean enabled, int intervalHours, String baseUrl, boolean cloudflare,
                             int timeoutSeconds, java.util.List<String> fallbackUrls) {
        }
    }

    public record Reputation(boolean enabled, long cacheSeconds, long requestIntervalMs,
                             int minConfirmations, boolean stopOnBlock,
                             boolean checkOnJoin, boolean kickOnJoin,
                             Provider iphub, Provider proxyradar, Provider cloudflareAsn,
                             Provider proxycheck, Provider isproxyip, IpInfo ipinfo) {
        public record Provider(boolean enabled, String apiKey) {
        }

        /** ipinfo.io: the Lite plan has no privacy/asn objects, paid plans do. */
        public record IpInfo(boolean enabled, String token, boolean lite) {
        }
    }

    /** Countries allowed to log in / register (enabled per context in {@link Enforcement}). */
    public record Country(java.util.List<String> allowed) {
    }

    public static final java.util.List<String> DEFAULT_BLOCK_PROVIDERS = java.util.List.of(
            "tor", "mullvad", "hetzner", "ovhcloud", "contabo", "digitalocean", "vultr", "linode",
            "scaleway", "upcloud", "leaseweb", "tencent", "alibaba", "baidu", "netease", "bytedance",
            "ucloud", "alibaba-cdn", "kingsoft", "hosting-extra", "bulletproof", "aws", "azure");

    /** Cloud and corporate ASNs that are commonly behind proxy/alt-account abuse. */
    public static final java.util.List<Integer> DEFAULT_BLOCK_ASNS = java.util.List.of(
            8075, 16509, 14618, 37963, 45102, 132203, 45090, 38365, 55967, 45062, 396986, 138699);

    /** Mirrors tried in order when the primary dataset host is unreachable. */
    public static final java.util.List<String> DEFAULT_FALLBACK_URLS = java.util.List.of(
            "https://cdn.jsdelivr.net/gh/rezmoss/cloud-provider-ip-addresses@main",
            "https://gcore.jsdelivr.net/gh/rezmoss/cloud-provider-ip-addresses@main");

    public record Geo(boolean enabled, String endpoint, int timeoutMs, long cacheSeconds,
                      long requestIntervalMs) {
    }

    public static IpCheckConfig from(FileConfiguration config) {
        String databaseFile = config.getString("storage.database-file", "ipcheck.db");
        boolean checkRegistrationIp = config.getBoolean("rules.check-registration-ip", true);
        boolean blacklistEnabled = config.getBoolean("rules.blacklist-enabled", true);
        boolean whitelistEnabled = config.getBoolean("rules.whitelist.enabled", false);

        // New section name is "builtin"; the old "datacenter" key keeps working.
        String prefix = config.contains("builtin") ? "builtin" : "datacenter";
        java.util.List<String> blockProviders = config.contains(prefix + ".block-providers")
                ? config.getStringList(prefix + ".block-providers")
                : DEFAULT_BLOCK_PROVIDERS;
        String baseUrl = config.getString(prefix + ".update.base-url",
                "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main");
        java.util.List<String> fallbackUrls = config.contains(prefix + ".update.fallback-urls")
                ? config.getStringList(prefix + ".update.fallback-urls")
                : DEFAULT_FALLBACK_URLS;
        Builtin.Update update = new Builtin.Update(
                config.getBoolean(prefix + ".update.enabled", true),
                Math.max(1, config.getInt(prefix + ".update.interval-hours", 24)),
                baseUrl == null || baseUrl.isBlank()
                        ? "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main"
                        : baseUrl.trim(),
                config.getBoolean(prefix + ".update.cloudflare", true),
                Math.max(3, config.getInt(prefix + ".update.timeout-seconds", 8)),
                java.util.List.copyOf(fallbackUrls));
        Builtin builtin = new Builtin(config.getBoolean(prefix + ".enabled", true), blockProviders, update);

        // One ASN block list for every channel: bundled range tables and API answers.
        java.util.List<Integer> blockAsns = readBlockAsns(config);

        Reputation reputation = new Reputation(
                config.getBoolean("reputation.enabled", true),
                Math.max(0L, config.getLong("reputation.cache-seconds", 43200L)),
                Math.max(0L, config.getLong("reputation.request-interval-ms", 1000L)),
                Math.max(1, config.getInt("reputation.min-confirmations", 1)),
                config.getBoolean("reputation.stop-on-block", true),
                config.getBoolean("reputation.check-on-join", true),
                config.getBoolean("reputation.kick-on-join", true),
                new Reputation.Provider(config.getBoolean("reputation.iphub.enabled", false),
                        config.getString("reputation.iphub.api-key", "")),
                new Reputation.Provider(config.getBoolean("reputation.proxyradar.enabled", false),
                        config.getString("reputation.proxyradar.api-key", "")),
                new Reputation.Provider(config.getBoolean("reputation.cloudflare-asn.enabled", false),
                        config.getString("reputation.cloudflare-asn.api-token", "")),
                new Reputation.Provider(config.getBoolean("reputation.proxycheck.enabled", false),
                        config.getString("reputation.proxycheck.api-key", "")),
                new Reputation.Provider(config.getBoolean("reputation.isproxyip.enabled", false),
                        config.getString("reputation.isproxyip.api-key", "")),
                new Reputation.IpInfo(config.getBoolean("reputation.ipinfo.enabled", false),
                        config.getString("reputation.ipinfo.api-token", ""),
                        "lite".equalsIgnoreCase(config.getString("reputation.ipinfo.plan", "full"))));

        Alts alts = new Alts(
                config.getBoolean("alts.alert.enabled", true),
                Math.max(1, config.getInt("alts.alert.threshold", 2)),
                config.getBoolean("alts.alert.console", true));

        java.util.List<String> allowedCountries = config.contains("country.allowed")
                ? config.getStringList("country.allowed")
                : java.util.List.of("CN");
        Country country = new Country(java.util.List.copyOf(allowedCountries));
        Enforcement enforcement = readEnforcement(config);

        Audit audit = new Audit(
                config.getBoolean("audit.enabled", true),
                Math.max(0, config.getInt("audit.retention-days", 180)),
                config.getBoolean("audit.record-attempts", true));

        String endpoint = config.getString("geo.endpoint", DEFAULT_ENDPOINT);
        Geo geo = new Geo(
                config.getBoolean("geo.enabled", false),
                endpoint == null || endpoint.isBlank() ? DEFAULT_ENDPOINT : endpoint,
                Math.max(500, config.getInt("geo.timeout-ms", 3000)),
                Math.max(0L, config.getLong("geo.cache-seconds", 86400L)),
                Math.max(0L, config.getLong("geo.request-interval-ms", 1200L)));

        String consoleName = config.getString("console-name", "Console");
        Registration registration = new Registration(
                config.getBoolean("registration.block-noncompliant", true));
        return new IpCheckConfig(
                databaseFile == null || databaseFile.isBlank() ? "ipcheck.db" : databaseFile,
                checkRegistrationIp,
                alts,
                blacklistEnabled,
                whitelistEnabled,
                builtin,
                blockAsns,
                reputation,
                country,
                audit,
                geo,
                registration,
                enforcement,
                consoleName == null || consoleName.isBlank() ? "Console" : consoleName);
    }

    /**
     * Reads the per-context switches. Older configs only had login-wide switches
     * (reputation.block-* and country.enabled): those become the login values and
     * registration starts strict (all categories blocked).
     */
    private static Enforcement readEnforcement(FileConfiguration config) {
        if (config.contains("enforcement.login") || config.contains("enforcement.register")) {
            Checks login = readChecks(config, "enforcement.login",
                    new Checks(true, true, true, false, true, true));
            Checks register = readChecks(config, "enforcement.register", Checks.ALL);
            return new Enforcement(login, register);
        }
        Checks login = new Checks(
                config.getBoolean("reputation.block-proxy", true),
                config.getBoolean("reputation.block-public-proxy", true),
                config.getBoolean("reputation.block-vpn", true),
                config.getBoolean("reputation.block-hosting", false),
                config.getBoolean("reputation.block-tor", true),
                config.getBoolean("country.enabled", true));
        return new Enforcement(login, Checks.ALL);
    }

    private static Checks readChecks(FileConfiguration config, String path, Checks fallback) {
        return new Checks(
                config.getBoolean(path + ".proxy", fallback.proxy()),
                config.getBoolean(path + ".public-proxy", fallback.publicProxy()),
                config.getBoolean(path + ".vpn", fallback.vpn()),
                config.getBoolean(path + ".hosting", fallback.hosting()),
                config.getBoolean(path + ".tor", fallback.tor()),
                config.getBoolean(path + ".country", fallback.country()));
    }

    /**
     * Reads the unified {@code block-asns} list. Configs from older versions kept
     * the list in {@code reputation.block-asns} and/or {@code datacenter.block-asns};
     * both are merged so nothing is lost on upgrade.
     */
    private static java.util.List<Integer> readBlockAsns(FileConfiguration config) {
        if (config.contains("block-asns")) {
            return java.util.List.copyOf(config.getIntegerList("block-asns"));
        }
        LinkedHashSet<Integer> merged = new LinkedHashSet<>();
        if (config.contains("reputation.block-asns")) {
            merged.addAll(config.getIntegerList("reputation.block-asns"));
        } else {
            merged.addAll(DEFAULT_BLOCK_ASNS);
        }
        if (config.contains("datacenter.block-asns")) {
            merged.addAll(config.getIntegerList("datacenter.block-asns"));
        }
        if (config.contains("builtin.block-asns")) {
            merged.addAll(config.getIntegerList("builtin.block-asns"));
        }
        return java.util.List.copyOf(merged);
    }

    public long auditRetentionMillis() {
        return audit.retentionDays() * 86_400_000L;
    }
}
