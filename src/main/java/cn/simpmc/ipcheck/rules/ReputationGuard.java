package cn.simpmc.ipcheck.rules;

import java.net.InetAddress;
import java.util.Optional;

/** Answers whether a cached reputation result blocks the address. */
public interface ReputationGuard {
    record ReputationVerdict(String provider, String reason) {
    }

    Optional<ReputationVerdict> deny(InetAddress address);

    static ReputationGuard none() {
        return address -> Optional.empty();
    }
}
