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
 * proxycheck.io v3. The result nests everything under the queried address and
 * reports detections as booleans, with {@code network.type} telling hosting
 * networks apart from residential ones.
 */
public final class ProxyCheckProvider implements ReputationProvider {
    private static final String ENDPOINT = "https://proxycheck.io/v3/";

    private final String apiKey;

    public ProxyCheckProvider(String apiKey) {
        this.apiKey = apiKey;
    }

    @Override
    public String name() {
        return "proxycheck";
    }

    @Override
    public HttpRequest request(String ip) {
        String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8).replace("+", "%20");
        String url = ENDPOINT + encoded + "?key=" + URLEncoder.encode(apiKey, StandardCharsets.UTF_8)
                + "&short=1";
        return HttpRequest.newBuilder(URI.create(url))
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(8))
                .GET()
                .build();
    }

    @Override
    public Optional<ReputationResult> parse(String ip, String payload) {
        try {
            JsonObject root = JsonParser.parseString(payload).getAsJsonObject();
            String status = string(root, "status");
            if (!"ok".equals(status) && !"warning".equals(status)) {
                return Optional.empty();
            }
            JsonObject data = root.has(ip) && root.get(ip).isJsonObject()
                    ? root.getAsJsonObject(ip) : root;
            JsonObject detections = object(data, "detections");
            JsonObject network = object(data, "network");

            boolean proxy = bool(detections, "proxy") || bool(detections, "anonymous");
            boolean vpn = bool(detections, "vpn");
            boolean tor = bool(detections, "tor");
            boolean hosting = bool(detections, "hosting")
                    || "Hosting".equalsIgnoreCase(string(network, "type"));
            Integer asn = parseAsn(string(network, "asn"));
            String organisation = string(network, "provider");
            String country = string(object(data, "location"), "country_code");
            String detail;
            if (tor) {
                detail = "Tor";
            } else if (proxy) {
                detail = "proxy";
            } else if (vpn) {
                detail = "VPN";
            } else if (hosting) {
                detail = "hosting";
            } else {
                detail = "clean";
            }
            return Optional.of(new ReputationResult(name(), ip, proxy, vpn, hosting, tor, false, false,
                    asn, organisation, country, detail));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static Integer parseAsn(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String digits = value.trim().toUpperCase(java.util.Locale.ROOT).startsWith("AS")
                ? value.trim().substring(2) : value.trim();
        try {
            return Integer.valueOf(digits);
        } catch (NumberFormatException exception) {
            return null;
        }
    }

    private static JsonObject object(JsonObject parent, String key) {
        return parent.has(key) && parent.get(key).isJsonObject() ? parent.getAsJsonObject(key) : new JsonObject();
    }

    private static boolean bool(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() && object.get(key).getAsBoolean();
    }

    private static String string(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : null;
    }
}
