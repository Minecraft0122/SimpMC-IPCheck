package cn.simpmc.ipcheck.reputation;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;

/** Turns provider flags into a deny reason according to config. */
public record ReputationPolicy(boolean blockProxy, boolean blockVpn, boolean blockHosting, boolean blockTor,
                               boolean blockPublicProxy, Set<Integer> blockAsns, int minConfirmations) {

    /** A deny decision plus how many providers agreed on it. */
    public record Verdict(String provider, String reason, int confirmations) {
    }

    public static ReputationPolicy none() {
        return new ReputationPolicy(false, false, false, false, false, Set.of(), 1);
    }

    public static ReputationPolicy of(boolean blockProxy, boolean blockVpn, boolean blockHosting,
                                      boolean blockTor, boolean blockPublicProxy, List<Integer> blockAsns) {
        return of(blockProxy, blockVpn, blockHosting, blockTor, blockPublicProxy, blockAsns, 1);
    }

    public static ReputationPolicy of(boolean blockProxy, boolean blockVpn, boolean blockHosting,
                                      boolean blockTor, boolean blockPublicProxy, List<Integer> blockAsns,
                                      int minConfirmations) {
        return new ReputationPolicy(blockProxy, blockVpn, blockHosting, blockTor, blockPublicProxy,
                Set.copyOf(blockAsns), Math.max(1, minConfirmations));
    }

    public boolean active() {
        return blockProxy || blockVpn || blockHosting || blockTor || blockPublicProxy || !blockAsns.isEmpty();
    }

    public Optional<String> denyReason(ReputationResult result) {
        if (blockTor && result.tor()) {
            return Optional.of("Tor");
        }
        if (blockPublicProxy && result.publicProxy()) {
            return Optional.of("public proxy");
        }
        if (blockVpn && result.vpn()) {
            return Optional.of("VPN");
        }
        if (blockHosting && result.hosting()) {
            return Optional.of("hosting");
        }
        if (blockProxy && result.proxy()) {
            return Optional.of("proxy");
        }
        if (result.asn() != null && blockAsns.contains(result.asn())) {
            return Optional.of("ASN " + result.asn());
        }
        return Optional.empty();
    }

    /**
     * Cross-checks every provider verdict for one address. With
     * {@code minConfirmations} above 1 the address is only denied when that many
     * distinct providers agree, which filters single-source false positives.
     */
    public Optional<Verdict> evaluate(Collection<ReputationResult> results) {
        if (!active() || results == null || results.isEmpty()) {
            return Optional.empty();
        }
        List<Verdict> hits = new ArrayList<>();
        Set<String> counted = new HashSet<>();
        for (ReputationResult result : results) {
            if (result == null || !counted.add(result.provider())) {
                continue;
            }
            Optional<String> reason = denyReason(result);
            reason.ifPresent(value -> hits.add(new Verdict(result.provider(), value, 0)));
        }
        if (hits.size() < minConfirmations) {
            return Optional.empty();
        }
        Verdict first = hits.get(0);
        return Optional.of(new Verdict(first.provider(), first.reason(), hits.size()));
    }
}
