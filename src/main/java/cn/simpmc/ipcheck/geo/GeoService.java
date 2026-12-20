package cn.simpmc.ipcheck.geo;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import cn.simpmc.ipcheck.config.IpCheckConfig;
import cn.simpmc.ipcheck.model.GeoCacheEntry;
import cn.simpmc.ipcheck.model.GeoInfo;
import cn.simpmc.ipcheck.storage.GeoCacheStore;

/**
 * Optional geo/datacenter lookup. Requests run on one dedicated thread with a
 * minimum spacing so a free provider rate limit is not tripped, and results are
 * cached in SQLite plus an in-memory map.
 */
public final class GeoService implements AutoCloseable {
    private final Logger logger;
    private final GeoCacheStore cache;
    private final Supplier<IpCheckConfig.Geo> options;
    private final HttpClient http;
    private final ExecutorService executor;
    private final AtomicLong lastRequestAt = new AtomicLong();

    public GeoService(Logger logger, GeoCacheStore cache, Supplier<IpCheckConfig.Geo> options) {
        this.logger = logger;
        this.cache = cache;
        this.options = options;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        this.executor = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "IPCheck-Geo");
            thread.setDaemon(true);
            return thread;
        });
    }

    /** Returns the last cached result without any network request. */
    public CompletableFuture<Optional<GeoInfo>> cached(String ip) {
        return cache.get(ip).thenApply(entry -> entry.flatMap(value -> parse(value.payload())));
    }

    public CompletableFuture<Optional<GeoInfo>> lookup(String ip, boolean force) {
        IpCheckConfig.Geo geo = options.get();
        if (!geo.enabled()) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        return CompletableFuture.supplyAsync(() -> fetch(ip, geo, force), executor);
    }

    private Optional<GeoInfo> fetch(String ip, IpCheckConfig.Geo geo, boolean force) {
        long now = System.currentTimeMillis();
        Optional<GeoCacheEntry> cachedEntry;
        try {
            cachedEntry = cache.get(ip).join();
        } catch (RuntimeException exception) {
            cachedEntry = Optional.empty();
        }
        if (!force && cachedEntry.isPresent() && fresh(cachedEntry.get(), geo, now)) {
            Optional<GeoInfo> parsed = parse(cachedEntry.get().payload());
            if (parsed.isPresent()) {
                return parsed;
            }
        }
        pace(geo.requestIntervalMs());
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(geo.endpoint().replace("%ip%", encode(ip))))
                    .timeout(Duration.ofMillis(geo.timeoutMs()))
                    .header("User-Agent", "SimpMC-IPCheck")
                    .GET()
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                logger.log(Level.FINE, "归属地查询 {0} 返回 HTTP {1}", new Object[] {ip, response.statusCode()});
                return fallback(cachedEntry);
            }
            Optional<GeoInfo> parsed = parse(response.body());
            parsed.ifPresent(info -> cache.put(ip, response.body(), now));
            return parsed.isPresent() ? parsed : fallback(cachedEntry);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return fallback(cachedEntry);
        } catch (Exception exception) {
            logger.log(Level.FINE, "归属地查询失败：" + ip, exception);
            return fallback(cachedEntry);
        }
    }

    private static Optional<GeoInfo> fallback(Optional<GeoCacheEntry> entry) {
        return entry.flatMap(value -> parse(value.payload()));
    }

    private static boolean fresh(GeoCacheEntry entry, IpCheckConfig.Geo geo, long now) {
        return geo.cacheSeconds() > 0L && now - entry.fetchedAt() < geo.cacheSeconds() * 1000L;
    }

    private void pace(long interval) {
        if (interval <= 0L) {
            return;
        }
        while (true) {
            long last = lastRequestAt.get();
            long now = System.currentTimeMillis();
            long wait = last + interval - now;
            if (wait <= 0L) {
                if (lastRequestAt.compareAndSet(last, now)) {
                    return;
                }
                continue;
            }
            try {
                Thread.sleep(wait);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private static String encode(String ip) {
        return URLEncoder.encode(ip, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /** Parses the flat JSON object returned by ip-api.com style providers. */
    public static Optional<GeoInfo> parse(String payload) {
        if (payload == null || payload.isBlank()) {
            return Optional.empty();
        }
        try {
            JsonObject object = JsonParser.parseString(payload).getAsJsonObject();
            if (object.has("status") && "fail".equals(object.get("status").getAsString())) {
                return Optional.empty();
            }
            return Optional.of(new GeoInfo(
                    text(object, "query"),
                    text(object, "country"),
                    text(object, "regionName"),
                    text(object, "city"),
                    text(object, "isp"),
                    text(object, "as"),
                    bool(object, "proxy"),
                    bool(object, "hosting")));
        } catch (RuntimeException exception) {
            return Optional.empty();
        }
    }

    private static String text(JsonObject object, String key) {
        try {
            return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : "-";
        } catch (RuntimeException exception) {
            return "-";
        }
    }

    private static boolean bool(JsonObject object, String key) {
        try {
            return object.has(key) && object.get(key).getAsBoolean();
        } catch (RuntimeException exception) {
            return false;
        }
    }

    @Override
    public void close() {
        executor.shutdownNow();
    }
}
