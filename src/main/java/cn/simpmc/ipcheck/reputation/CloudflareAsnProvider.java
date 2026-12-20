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
 * Cloudflare Radar IP entity: resolves the ASN of an address. Requires a token
 * with {@code Radar Read}; it reports no proxy flags, so it only feeds the ASN
 * part of the policy.
 */
public final class CloudflareAsnProvider implements ReputationProvider {
    private static final String ENDPOINT = "https://api.cloudflare.com/client/v4/radar/entities/ip?ip=";

    private final String apiToken;

    public CloudflareAsnProvider(String apiToken) {
        this.apiToken = apiToken;
    }

    @Override
    public String name() {
        return "cloudflare-asn";
    }

    @Override
    public HttpRequest request(String ip) {
        String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8).replace("+", "%20");
        return HttpRequest.newBuilder(URI.create(ENDPOINT + encoded))
                .header("Authorization", "Bearer " + apiToken)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(8))
                .GET()
                .build();
    }

    @Override
    public Optional<ReputationResult> parse(String ip, String payload) {
        try {
            JsonObject root = JsonParser.parseString(payload).getAsJsonObject();
            if (!root.has("success") || !root.get("success").getAsBoolean()) {
                return Optional.empty();
            }
            JsonObject result = root.has("result") && root.get("result").isJsonObject()
                    ? root.getAsJsonObject("result") : new JsonObject();
            JsonObject entity = result.has("ip") && result.get("ip").isJsonObject()
                    ? result.getAsJsonObject("ip") : new JsonObject();
            Integer asn = null;
            if (entity.has("asn") && !entity.get("asn").isJsonNull()) {
                String raw = entity.get("asn").getAsString();
                try {
                    asn = Integer.valueOf(raw);
                } catch (NumberFormatException ignored) {
                    asn = null;
                }
            }
            String organization = text(entity, "asnOrgName");
            String name = text(entity, "asnName");
            String country = text(entity, "location");
            return Optional.of(new ReputationResult(
                    name(), ip, false, false, false, false, false, false,
                    asn, organization, country, name == null ? "-" : name));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static String text(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : null;
    }
}
