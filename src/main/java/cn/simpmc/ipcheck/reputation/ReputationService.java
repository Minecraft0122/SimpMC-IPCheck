package cn.simpmc.ipcheck.reputation;

import java.io.IOException;
import java.net.InetAddress;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;

import cn.simpmc.ipcheck.rules.ReputationGuard;
import cn.simpmc.ipcheck.storage.ReputationStore;
import cn.simpmc.ipcheck.util.IpUtil;

/**
 * Caches provider verdicts and answers login checks from memory only, so a slow
 * or rate-limited API never delays a login. Live lookups run on one paced
 * background thread and refresh the cache for the next connection.
 */
public final class ReputationService implements ReputationGuard, AutoCloseable {
    public record Config(List<ReputationProvider> providers, ReputationPolicy policy, long cacheSeconds,
                         long requestIntervalMs, boolean stopOnBlock) {
    }

    private record Cached(ReputationResult result, long fetchedAt) {
    }

    private final Logger logger;
    private final ReputationStore store;
    private final HttpClient http;
    private final ExecutorService executor;
    /** Last request per provider, so one channel's pacing never blocks another's. */
    private final Map<String, AtomicLong> lastRequestAt = new ConcurrentHashMap<>();
    /** Providers already warned about throttling / a rejected key; warning only once per session. */
    private final java.util.Set<String> warnedOnce = ConcurrentHashMap.newKeySet();
    private final Map<String, Map<String, Cached>> memory = new ConcurrentHashMap<>();
    private volatile Config config = new Config(List.of(), ReputationPolicy.none(), 0L, 0L, true);

    public ReputationService(Logger logger, ReputationStore store) {
        this.logger = logger;
        this.store = store;
        this.http = HttpClient.newBuilder()
                .connectTimeout(java.time.Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        this.executor = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "IPCheck-Reputation");
            thread.setDaemon(true);
            return thread;
        });
    }

    public void apply(Config replacement) {
        this.config = replacement;
    }

    public Config config() {
        return config;
    }

    public ReputationPolicy policy() {
        return config.policy();
    }

    /** Number of distinct addresses currently held in memory. */
    public int cachedIps() {
        return memory.size();
    }

    /** Total provider verdicts currently held in memory. */
    public int cachedEntries() {
        return memory.values().stream().mapToInt(Map::size).sum();
    }

    /**
     * Countries reported for this address by the cached verdicts, ordered by how
     * many channels agree. Used as the location basis when the bundled APNIC table
     * has no record for the address.
     */
    public Map<String, List<String>> countriesOf(String ip) {
        Map<String, Cached> cached = memory.get(ip);
        if (cached == null) {
            return Map.of();
        }
        return groupCountries(cached.values().stream().map(Cached::result).toList());
    }

    /**
     * Groups the countries reported by a set of verdicts, most-voted first. A
     * single disagreeing channel therefore cannot override the majority.
     */
    public static Map<String, List<String>> groupCountries(java.util.Collection<ReputationResult> results) {
        if (results == null || results.isEmpty()) {
            return Map.of();
        }
        Map<String, List<String>> votes = new LinkedHashMap<>();
        for (ReputationResult result : results) {
            if (result == null) {
                continue;
            }
            String code = result.countryCode();
            if (code == null || code.isBlank()) {
                continue;
            }
            votes.computeIfAbsent(code.trim().toUpperCase(Locale.ROOT), key -> new ArrayList<>())
                    .add(result.provider());
        }
        if (votes.size() <= 1) {
            return votes;
        }
        return votes.entrySet().stream()
                .sorted((left, right) -> Integer.compare(right.getValue().size(), left.getValue().size()))
                .collect(java.util.stream.Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue,
                        (left, right) -> left, LinkedHashMap::new));
    }

    /** The country most channels agree on, or empty when none reported one. */
    public Optional<String> countryOf(String ip) {
        return countriesOf(ip).keySet().stream().findFirst();
    }

    /** Loads the durable cache into memory; must run after the database is ready. */
    public void preload() {
        try {
            for (ReputationStore.Entry entry : store.all().join()) {
                remember(entry.ip(), entry.result(), entry.fetchedAt());
            }
        } catch (RuntimeException exception) {
            logger.log(Level.WARNING, "代理检测缓存预加载失败", exception);
        }
    }

    @Override
    public Optional<ReputationVerdict> deny(InetAddress address) {
        Config current = config;
        if (!current.policy().active()) {
            return Optional.empty();
        }
        return denyWith(current.policy(), address);
    }

    /** Evaluates cached verdicts with an explicit policy (registration has its own switches). */
    public Optional<ReputationVerdict> denyWith(ReputationPolicy policy, InetAddress address) {
        if (policy == null || !policy.active()) {
            return Optional.empty();
        }
        Map<String, Cached> cached = memory.get(IpUtil.normalize(address));
        if (cached == null) {
            return Optional.empty();
        }
        return policy.evaluate(cached.values().stream().map(Cached::result).toList())
                .map(verdict -> new ReputationVerdict(verdict.provider(), verdict.reason()));
    }

    /** Live lookup against every configured provider, reusing fresh cache entries unless forced. */
    public CompletableFuture<List<ReputationResult>> lookup(String ip, boolean force) {
        Config current = config;
        if (current.providers().isEmpty()) {
            return CompletableFuture.completedFuture(List.of());
        }
        return CompletableFuture.supplyAsync(() -> lookupBlocking(ip, force, current), executor);
    }

    /**
     * Blocking variant for callers that already run on their own background
     * thread. Respects the cache and the request pacing, so it is safe to use on
     * a login/join path without burning quota.
     */
    public List<ReputationResult> lookupNow(String ip, boolean force) {
        Config current = config;
        if (current.providers().isEmpty()) {
            return List.of();
        }
        return lookupBlocking(ip, force, current);
    }

    public void warm(String ip) {
        lookup(ip, false).exceptionally(throwable -> {
            logger.log(Level.FINE, "代理检测预热失败：" + ip, throwable);
            return List.of();
        });
    }

    /**
     * Whether every enabled provider already has a fresh cached verdict for this
     * address. Registration uses it to refuse a player until the check finished.
     * Always true when no provider is enabled (local checks alone are complete).
     */
    public boolean hasCompleteCache(String ip) {
        Config current = config;
        if (current.providers().isEmpty() || current.cacheSeconds() <= 0L) {
            return true;
        }
        Map<String, Cached> perIp = memory.get(ip);
        if (perIp == null) {
            return false;
        }
        long now = System.currentTimeMillis();
        for (ReputationProvider provider : current.providers()) {
            Cached cached = perIp.get(provider.name());
            if (cached == null || !fresh(cached.fetchedAt(), current, now)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Queries every configured provider in parallel. The local cache is ignored,
     * nothing short-circuits, and every answer (including failures) is reported
     * back. Fresh verdicts are written to the cache so later joins benefit.
     */
    public ReputationProbe probeAll(String ip) {
        return probe(ip, config.providers());
    }

    /** Like {@link #probeAll} but only for the given subset of channels. */
    public ReputationProbe probe(String ip, List<ReputationProvider> providers) {
        ReputationProbe probe = new ReputationProbe(
                providers.stream().map(ReputationProvider::name).toList());
        if (providers.isEmpty()) {
            probe.complete(List.of());
            return probe;
        }
        List<CompletableFuture<ReputationProbe.Outcome>> futures = new ArrayList<>(providers.size());
        for (ReputationProvider provider : providers) {
            futures.add(probeOne(provider, ip)
                    .whenComplete((outcome, error) -> probe.markCompleted()));
        }
        CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]))
                .whenComplete((ignored, error) -> probe.complete(
                        futures.stream().map(CompletableFuture::join).toList()));
        return probe;
    }

    private CompletableFuture<ReputationProbe.Outcome> probeOne(ReputationProvider provider, String ip) {
        String name = provider.name();
        CompletableFuture<HttpResponse<String>> call;
        try {
            call = http.sendAsync(provider.request(ip), HttpResponse.BodyHandlers.ofString());
        } catch (RuntimeException exception) {
            return CompletableFuture.completedFuture(
                    ReputationProbe.Outcome.failed(name, "请求构造失败"));
        }
        return call.handle((response, error) -> {
            if (error != null) {
                return ReputationProbe.Outcome.failed(name, describe(error));
            }
            int status = response.statusCode();
            if (status == 401 || status == 403) {
                return ReputationProbe.Outcome.failed(name, "HTTP " + status + "（密钥无效）");
            }
            if (status == 429) {
                return ReputationProbe.Outcome.failed(name, "HTTP 429（触发限流）");
            }
            if (status != 200) {
                return ReputationProbe.Outcome.failed(name, "HTTP " + status);
            }
            Optional<ReputationResult> parsed = provider.parse(ip, response.body());
            if (parsed.isEmpty()) {
                return ReputationProbe.Outcome.failed(name, "响应无法解析");
            }
            long now = System.currentTimeMillis();
            remember(ip, parsed.get(), now);
            store.put(ip, parsed.get(), now);
            return new ReputationProbe.Outcome(name, parsed.get(), null);
        });
    }

    private static String describe(Throwable error) {
        Throwable root = error;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String message = root.getMessage();
        return root.getClass().getSimpleName() + (message == null ? "" : "：" + message);
    }

    private List<ReputationResult> lookupBlocking(String ip, boolean force, Config current) {
        List<ReputationResult> results = new ArrayList<>();
        long now = System.currentTimeMillis();
        for (ReputationProvider provider : current.providers()) {
            Map<String, Cached> perIp = memory.get(ip);
            Cached cached = perIp == null ? null : perIp.get(provider.name());
            if (!force && cached != null && fresh(cached.fetchedAt(), current, now)) {
                results.add(cached.result());
                continue;
            }
            pace(provider.name(), current.requestIntervalMs());
            try {
                HttpResponse<String> response = http.send(provider.request(ip),
                        HttpResponse.BodyHandlers.ofString());
                int status = response.statusCode();
                if (status == 200) {
                    Optional<ReputationResult> parsed = provider.parse(ip, response.body());
                    if (parsed.isPresent()) {
                        results.add(parsed.get());
                        remember(ip, parsed.get(), now);
                        store.put(ip, parsed.get(), now);
                        if (shouldStopEarly(current, results)) {
                            break;
                        }
                        continue;
                    }
                } else if (status == 429) {
                    if (warnedOnce.add("429:" + provider.name())) {
                        logger.warning(provider.name() + " 触发限流（HTTP 429），后续不再重复提示；继续使用缓存结果。");
                    }
                } else if (status == 401 || status == 403) {
                    if (warnedOnce.add("auth:" + provider.name())) {
                        logger.warning(provider.name() + " 拒绝了 API 密钥（HTTP " + status
                                + "），后续不再重复提示；请检查对应配置项。");
                    }
                } else {
                    logger.log(Level.FINE, provider.name() + " 返回 HTTP " + status + "：" + ip);
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return results;
            } catch (IOException | RuntimeException exception) {
                logger.log(Level.FINE, provider.name() + " 查询失败：" + ip, exception);
            }
            if (cached != null) {
                results.add(cached.result());
                if (shouldStopEarly(current, results)) {
                    break;
                }
            }
        }
        return results;
    }

    /** Skips the remaining providers once a single-source decision is certain. */
    private static boolean shouldStopEarly(Config config, List<ReputationResult> results) {
        return config.stopOnBlock()
                && config.policy().minConfirmations() <= 1
                && config.policy().evaluate(results).isPresent();
    }

    private void remember(String ip, ReputationResult result, long fetchedAt) {
        memory.computeIfAbsent(ip, key -> new ConcurrentHashMap<>())
                .put(result.provider(), new Cached(result, fetchedAt));
    }

    private static boolean fresh(long fetchedAt, Config current, long now) {
        return current.cacheSeconds() > 0L && now - fetchedAt < current.cacheSeconds() * 1000L;
    }

    private void pace(String provider, long interval) {
        if (interval <= 0L) {
            return;
        }
        AtomicLong lastRequest = lastRequestAt.computeIfAbsent(provider, key -> new AtomicLong());
        while (true) {
            long last = lastRequest.get();
            long now = System.currentTimeMillis();
            long wait = last + interval - now;
            if (wait <= 0L) {
                if (lastRequest.compareAndSet(last, now)) {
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

    @Override
    public void close() {
        executor.shutdownNow();
    }
}
