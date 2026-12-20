package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.country.ConfiguredCountryGuard;
import cn.simpmc.ipcheck.country.CountryDatabase;
import cn.simpmc.ipcheck.util.IpUtil;

class CountryGuardTest {
    private static final CountryDatabase DATABASE = CountryDatabase.from(Map.of(
            "CN", List.of("1.2.3.0/24")));

    @Test
    void allowsAnAddressFromAnAllowedCountry() {
        ConfiguredCountryGuard guard = new ConfiguredCountryGuard(DATABASE, true, List.of("CN"));
        assertTrue(guard.blockedCountry(IpUtil.parse("1.2.3.4")).isEmpty());
    }

    @Test
    void blocksAKnownForeignCountry() {
        CountryDatabase database = CountryDatabase.from(Map.of(
                "CN", List.of("1.2.3.0/24"),
                "US", List.of("8.8.8.0/24")));
        ConfiguredCountryGuard guard = new ConfiguredCountryGuard(database, true, List.of("CN"));
        assertEquals(Optional.of("US"), guard.blockedCountry(IpUtil.parse("8.8.8.8")));
    }

    @Test
    void blocksAnUnknownAddressWithoutFallback() {
        ConfiguredCountryGuard guard = new ConfiguredCountryGuard(DATABASE, true, List.of("CN"));
        assertEquals(Optional.of(ConfiguredCountryGuard.UNKNOWN),
                guard.blockedCountry(IpUtil.parse("203.0.113.7")));
    }

    @Test
    void usesTheApiCountryWhenTheTableDoesNotKnowTheAddress() {
        ConfiguredCountryGuard allowed = new ConfiguredCountryGuard(DATABASE, true, List.of("CN"),
                ip -> "203.0.113.7".equals(ip) ? Optional.of("CN") : Optional.empty());
        assertTrue(allowed.blockedCountry(IpUtil.parse("203.0.113.7")).isEmpty());

        ConfiguredCountryGuard blocked = new ConfiguredCountryGuard(DATABASE, true, List.of("CN"),
                ip -> "203.0.113.7".equals(ip) ? Optional.of("US") : Optional.empty());
        assertEquals(Optional.of("US"), blocked.blockedCountry(IpUtil.parse("203.0.113.7")));
    }

    @Test
    void disabledGuardNeverBlocks() {
        ConfiguredCountryGuard guard = new ConfiguredCountryGuard(DATABASE, false, List.of("CN"));
        assertTrue(guard.blockedCountry(IpUtil.parse("8.8.8.8")).isEmpty());
    }
}