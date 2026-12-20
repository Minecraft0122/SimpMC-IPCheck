package cn.simpmc.ipcheck.reputation;

/**
 * Normalized answer from one reputation provider. Providers disagree on what
 * they expose, so a missing signal is simply {@code false}.
 */
public record ReputationResult(String provider, String ip, boolean proxy, boolean vpn, boolean hosting,
                               boolean tor, boolean publicProxy, boolean knownBot, Integer asn,
                               String organization, String countryCode, String detail) {
}
