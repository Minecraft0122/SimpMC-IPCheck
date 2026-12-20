package cn.simpmc.ipcheck.reputation;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Optional;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * ipinfo.io. The response shape depends on the plan: the Lite plan only returns
 * the core fields (an {@code org} string such as "AS15169 Google LLC"), while
 * Standard and above add an {@code asn} object and a {@code privacy} object with
 * the VPN/proxy/Tor/hosting flags.
 */
public final class IpInfoProvider implements ReputationProvider {
    public enum Plan {
        LITE,
        FULL
    }

    private static final String ENDPOINT = "https://ipinfo.io/";

    private final String token;
    private final Plan plan;

    public IpInfoProvider(String token, Plan plan) {
        this.token = token;
        this.plan = plan;
    }

    @Override
    public String name() {
        return "ipinfo";
    }

    @Override
    public HttpRequest request(String ip) {
        String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8).replace("+", "%20");
        String url = ENDPOINT + encoded + "/json?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8);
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
            if (root.has("bogon") || root.has("error")) {
                return Optional.empty();
            }
            JsonObject asnObject = object(root, "asn");
            Integer asn = plan == Plan.FULL ? parseAsn(string(asnObject, "asn"))
                    : parseAsnFromOrg(string(root, "org"));
            String organisation = plan == Plan.FULL ? string(asnObject, "name") : string(root, "org");
            String country = string(root, "country");

            boolean vpn = false;
            boolean proxy = false;
            boolean tor = false;
            boolean hosting = false;
            boolean relay = false;
            String detail = plan == Plan.LITE ? "lite" : "clean";
            if (plan == Plan.FULL) {
                JsonObject privacy = object(root, "privacy");
                vpn = bool(privacy, "vpn");
                proxy = bool(privacy, "proxy");
                tor = bool(privacy, "tor");
                hosting = bool(privacy, "hosting")
                        || "hosting".equalsIgnoreCase(string(asnObject, "type"));
                relay = bool(privacy, "relay");
                String service = string(privacy, "service");
                if (tor) {
                    detail = "Tor";
                } else if (proxy) {
                    detail = "proxy";
                } else if (vpn) {
                    detail = "VPN";
                } else if (hosting) {
                    detail = "hosting";
                } else if (relay) {
                    detail = "relay";
                } else if (service != null && !service.isBlank()) {
                    detail = service;
                }
            }
            return Optional.of(new ReputationResult(name(), ip, proxy, vpn, hosting, tor, relay, false,
                    asn, organisation, country, detail));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static Integer parseAsn(String value) {
        return value == null || value.isBlank() ? null : parseAsnFromOrg("AS" + value.replaceFirst("(?i)^as", ""));
    }

    /** "AS15169 Google LLC" -> 15169 */
    private static Integer parseAsnFromOrg(String org) {
        if (org == null || org.isBlank()) {
            return null;
        }
        String[] parts = org.trim().split("\\s+");
        String first = parts[0].toUpperCase(Locale.ROOT);
        if (!first.startsWith("AS")) {
            return null;
        }
        try {
            return Integer.valueOf(first.substring(2));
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
