package cn.simpmc.ipcheck.country;

import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import cn.simpmc.ipcheck.datacenter.DatacenterDatabase;

/**
 * Country lookup over the bundled APNIC allocations. The country code is used as
 * the provider name, so the interval tables of {@link DatacenterDatabase} can be
 * reused as-is.
 */
public final class CountryDatabase {
    private final DatacenterDatabase database;

    private CountryDatabase(DatacenterDatabase database) {
        this.database = database;
    }

    public static CountryDatabase from(Map<String, List<String>> ranges) {
        DatacenterDatabase.Builder builder = DatacenterDatabase.builder();
        ranges.forEach(builder::addAll);
        return new CountryDatabase(builder.build());
    }

    public Optional<String> countryOf(InetAddress address) {
        return database.providerOf(address);
    }

    public Set<String> countries() {
        return database.providers();
    }

    public int rangeCount() {
        return database.rangeCount();
    }
}
