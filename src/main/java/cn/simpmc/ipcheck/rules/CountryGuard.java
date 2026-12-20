package cn.simpmc.ipcheck.rules;

import java.net.InetAddress;
import java.util.Optional;

/** Answers whether an address is outside the allowed countries. */
public interface CountryGuard {
    /** @return the country code that caused the block, or empty when allowed */
    Optional<String> blockedCountry(InetAddress address);

    static CountryGuard none() {
        return address -> Optional.empty();
    }
}
