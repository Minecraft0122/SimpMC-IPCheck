package cn.simpmc.ipcheck.reputation;

import java.net.http.HttpRequest;
import java.util.Optional;

/** A remote proxy/VPN detection service. */
public interface ReputationProvider {
    String name();

    HttpRequest request(String ip);

    /** Parses a successful response body; an unusable body yields empty. */
    Optional<ReputationResult> parse(String ip, String payload);
}
