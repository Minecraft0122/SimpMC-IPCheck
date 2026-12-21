package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.reputation.ReputationResult;
import cn.simpmc.ipcheck.reputation.ReputationService;

/** The country reported by the proxy APIs feeds the location check. */
class ReputationCountryTest {
    private static ReputationResult verdict(String provider, String country) {
        return new ReputationResult(provider, "203.0.113.7", false, false, false, false, false, false,
                null, "-", country, "-");
    }

    @Test
    void groupsCountriesByVotes() {
        Map<String, List<String>> grouped = ReputationService.groupCountries(List.of(
                verdict("iphub", "JP"),
                verdict("proxyradar", "jp"),
                verdict("ipinfo", "US")));

        assertEquals(List.of("JP", "US"), List.copyOf(grouped.keySet()));
        assertEquals(List.of("iphub", "proxyradar"), grouped.get("JP"));
        assertEquals(List.of("ipinfo"), grouped.get("US"));
    }

    @Test
    void ignoresChannelsWithoutACountry() {
        Map<String, List<String>> grouped = ReputationService.groupCountries(List.of(
                verdict("isproxyip", null),
                verdict("iphub", " "),
                verdict("ipinfo", "CN")));
        assertEquals(List.of("CN"), List.copyOf(grouped.keySet()));
    }

    @Test
    void emptyWhenNoChannelReportsACountry() {
        assertTrue(ReputationService.groupCountries(List.of(verdict("isproxyip", null))).isEmpty());
        assertTrue(ReputationService.groupCountries(List.of()).isEmpty());
    }

    @Test
    void majorityCountryComesFirst() {
        Optional<String> first = ReputationService.groupCountries(List.of(
                verdict("a", "US"),
                verdict("b", "DE"),
                verdict("c", "DE"))).keySet().stream().findFirst();
        assertEquals(Optional.of("DE"), first);
    }
}
