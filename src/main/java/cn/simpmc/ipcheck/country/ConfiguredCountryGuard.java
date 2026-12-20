package cn.simpmc.ipcheck.country;

import java.net.InetAddress;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import cn.simpmc.ipcheck.rules.CountryGuard;
import cn.simpmc.ipcheck.util.IpUtil;

/** Applies the configured country allowlist to the bundled allocations. */
public final class ConfiguredCountryGuard implements CountryGuard {
    public static final String UNKNOWN = "未知";

    private final CountryDatabase database;
    private final boolean enabled;
    private final Set<String> allowed;
    private final Function<String, Optional<String>> fallback;

    public ConfiguredCountryGuard(CountryDatabase database, boolean enabled, Collection<String> allowed) {
        this(database, enabled, allowed, ip -> Optional.empty());
    }

    /**
     * @param fallback consulted only when the bundled table does not know the
     *                 address, typically the country reported by a proxy API
     */
    public ConfiguredCountryGuard(CountryDatabase database, boolean enabled, Collection<String> allowed,
                                  Function<String, Optional<String>> fallback) {
        this.database = database;
        this.enabled = enabled;
        this.fallback = fallback;
        Set<String> normalized = new LinkedHashSet<>();
        for (String code : allowed) {
            if (code != null && !code.isBlank()) {
                normalized.add(code.trim().toUpperCase(Locale.ROOT));
            }
        }
        this.allowed = Set.copyOf(normalized);
    }

    @Override
    public Optional<String> blockedCountry(InetAddress address) {
        if (!enabled) {
            return Optional.empty();
        }
        String code = database.countryOf(address).orElse(null);
        if (code == null) {
            code = fallback.apply(IpUtil.normalize(address)).orElse(null);
        }
        if (code != null && allowed.contains(code)) {
            return Optional.empty();
        }
        return Optional.of(code == null ? UNKNOWN : code);
    }

    public Set<String> allowed() {
        return allowed;
    }

    public boolean enabled() {
        return enabled;
    }
}
