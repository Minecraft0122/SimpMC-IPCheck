package cn.simpmc.ipcheck.datacenter;

import java.net.InetAddress;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import cn.simpmc.ipcheck.rules.DatacenterGuard;

/** Applies the configured provider and ASN blocklist to the bundled database. */
public final class ConfiguredDatacenterGuard implements DatacenterGuard {
    private final DatacenterDatabase database;
    private final boolean enabled;
    private final Set<String> blockedProviders;

    public ConfiguredDatacenterGuard(DatacenterDatabase database, boolean enabled,
                                     Collection<String> blockedProviders) {
        this.database = database;
        this.enabled = enabled;
        this.blockedProviders = List.copyOf(blockedProviders).stream()
                .distinct()
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    @Override
    public Optional<String> blockedProvider(InetAddress address) {
        if (!enabled || blockedProviders.isEmpty()) {
            return Optional.empty();
        }
        return database.blockedProvider(address, blockedProviders);
    }

    public Set<String> blockedProviders() {
        return blockedProviders;
    }

    public boolean enabled() {
        return enabled;
    }
}
