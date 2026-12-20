package cn.simpmc.ipcheck.reputation;

import java.net.URI;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.Optional;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * IPHub v2: {@code block} is 0 for residential, 1 for hosting/proxy and 2 for a
 * lower-confidence suspicion. The service merges those into the proxy flag and
 * keeps the original verdict in {@code detail}.
 */
public final class IpHubProvider implements ReputationProvider {
    private static final String ENDPOINT = "https://v2.api.iphub.info/ip/";

    private final String apiKey;

    public IpHubProvider(String apiKey) {
        this.apiKey = apiKey;
    }

    @Override
    public String name() {
        return "iphub";
    }

    @Override
    public HttpRequest request(String ip) {
        return HttpRequest.newBuilder(URI.create(ENDPOINT + ip))
                .header("X-Key", apiKey)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(5))
                .GET()
                .build();
    }

    @Override
    public Optional<ReputationResult> parse(String ip, String payload) {
        try {
            JsonObject object = JsonParser.parseString(payload).getAsJsonObject();
            int block = object.has("block") && !object.get("block").isJsonNull()
                    ? object.get("block").getAsInt() : 0;
            Integer asn = object.has("asn") && !object.get("asn").isJsonNull()
                    ? object.get("asn").getAsInt() : null;
            String isp = text(object, "isp");
            String country = text(object, "countryCode");
            String reason = text(object, "blockReason");
            return Optional.of(new ReputationResult(
                    name(), ip, block == 1, false, block == 1, false, false, false,
                    asn, isp, country, reason == null ? "block=" + block : reason));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static String text(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : null;
    }
}
