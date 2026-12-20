package cn.simpmc.ipcheck.rules;

import java.net.InetAddress;
import java.util.Optional;

/** Answers whether an address belongs to a blocked datacenter or proxy range. */
public interface DatacenterGuard {
    Optional<String> blockedProvider(InetAddress address);

    static DatacenterGuard none() {
        return address -> Optional.empty();
    }
}
