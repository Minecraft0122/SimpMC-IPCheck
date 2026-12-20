package cn.simpmc.ipcheck.reputation;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * ProxyRadar v1: {@code proxy} is the overall classification, {@code flags}
 * split it into VPN, hosting, Tor and public proxy, and {@code enrichment}
 * carries the ASN and the network exposure score.
 */
public final class ProxyRadarProvider implements ReputationProvider {
    private static final String ENDPOINT = "https://proxyradar.io/v1/check?format=json&ip=";

    private final String apiKey;

    public ProxyRadarProvider(String apiKey) {
        this.apiKey = apiKey;
    }

    @Override
    public String name() {
        return "proxyradar";
    }

    @Override
    public HttpRequest request(String ip) {
        String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8).replace("+", "%20");
        return HttpRequest.newBuilder(URI.create(ENDPOINT + encoded))
                .header("Authorization", "Bearer " + apiKey)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(8))
                .GET()
                .build();
    }

    @Override
    public Optional<ReputationResult> parse(String ip, String payload) {
        try {
            JsonObject root = JsonParser.parseString(payload).getAsJsonObject();
            if (!root.has("status") || !"success".equals(root.get("status").getAsString())) {
                return Optional.empty();
            }
            boolean proxy = intOf(root, "proxy") == 1;
            JsonObject flags = root.has("flags") && root.get("flags").isJsonObject()
                    ? root.getAsJsonObject("flags") : new JsonObject();
            JsonObject enrichment = root.has("enrichment") && root.get("enrichment").isJsonObject()
                    ? root.getAsJsonObject("enrichment") : new JsonObject();
            JsonObject network = object(enrichment, "network");
            JsonObject risk = object(enrichment, "risk");
            JsonObject location = object(enrichment, "location");
            return Optional.of(new ReputationResult(
                    name(), ip, proxy,
                    boolOf(flags, "vpn"), boolOf(flags, "hosting"), boolOf(flags, "tor"),
                    boolOf(flags, "public_proxy"), boolOf(flags, "known_bot"),
                    network.has("asn") && !network.get("asn").isJsonNull() ? network.get("asn").getAsInt() : null,
                    string(network, "organization"),
                    string(location, "country_code"),
                    risk.has("level") && !risk.get("level").isJsonNull()
                            ? risk.get("level").getAsString() + "/" + intOf(risk, "score")
                            : "-"));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static JsonObject object(JsonObject parent, String key) {
        return parent.has(key) && parent.get(key).isJsonObject() ? parent.getAsJsonObject(key) : new JsonObject();
    }

    private static boolean boolOf(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() && object.get(key).getAsBoolean();
    }

    private static int intOf(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsInt() : 0;
    }

    private static String string(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : null;
    }
}
