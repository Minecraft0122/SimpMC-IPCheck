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
 * isproxyip.com returns a single overall verdict: {@code proxy} is 1 when the
 * address is a proxy, VPN, Tor exit or hosting network.
 */
public final class IsProxyIpProvider implements ReputationProvider {
    private static final String ENDPOINT = "https://api.isproxyip.com/v1/check.php?format=json&ip=";

    private final String apiKey;

    public IsProxyIpProvider(String apiKey) {
        this.apiKey = apiKey;
    }

    @Override
    public String name() {
        return "isproxyip";
    }

    @Override
    public HttpRequest request(String ip) {
        String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8).replace("+", "%20");
        String url = ENDPOINT + encoded + "&key=" + URLEncoder.encode(apiKey, StandardCharsets.UTF_8);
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
            if (!"success".equals(string(root, "status"))) {
                return Optional.empty();
            }
            boolean proxy = root.has("proxy") && !root.get("proxy").isJsonNull()
                    && root.get("proxy").getAsInt() == 1;
            return Optional.of(new ReputationResult(name(), ip, proxy, false, false, false, false, false,
                    null, null, null, proxy ? "proxy" : "clean"));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static String string(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : null;
    }
}
