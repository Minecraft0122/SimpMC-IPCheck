package cn.simpmc.ipcheck;

import java.io.File;
import java.io.InputStream;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.stream.Collectors;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import cn.simpmc.ipcheck.authme.AuthMeBridge;
import cn.simpmc.ipcheck.command.IpCheckCommand;
import cn.simpmc.ipcheck.config.IpCheckConfig;
import cn.simpmc.ipcheck.config.ConfigMigrator;
import cn.simpmc.ipcheck.datacenter.AsnCatalog;
import cn.simpmc.ipcheck.datacenter.ConfiguredDatacenterGuard;
import cn.simpmc.ipcheck.datacenter.DatacenterDatabase;
import cn.simpmc.ipcheck.datacenter.DatacenterFiles;
import cn.simpmc.ipcheck.geo.GeoService;
import cn.simpmc.ipcheck.country.ConfiguredCountryGuard;
import cn.simpmc.ipcheck.country.CountryDatabase;
import cn.simpmc.ipcheck.listener.LoginListener;
import cn.simpmc.ipcheck.model.AltMatch;
import cn.simpmc.ipcheck.model.AuthProfile;
import cn.simpmc.ipcheck.rules.RulePolicy;
import cn.simpmc.ipcheck.rules.DatacenterGuard;
import cn.simpmc.ipcheck.rules.ReputationGuard;
import cn.simpmc.ipcheck.rules.LoginCheck;
import cn.simpmc.ipcheck.rules.BypassList;
import cn.simpmc.ipcheck.rules.CountryGuard;
import cn.simpmc.ipcheck.whitelist.WhitelistFile;
import cn.simpmc.ipcheck.service.Messages;
import cn.simpmc.ipcheck.storage.AuditStore;
import cn.simpmc.ipcheck.storage.Database;
import cn.simpmc.ipcheck.storage.GeoCacheStore;
import cn.simpmc.ipcheck.storage.ReputationStore;
import cn.simpmc.ipcheck.storage.RuleStore;
import cn.simpmc.ipcheck.reputation.IpHubProvider;
import cn.simpmc.ipcheck.reputation.CloudflareAsnProvider;
import cn.simpmc.ipcheck.reputation.IpInfoProvider;
import cn.simpmc.ipcheck.reputation.IsProxyIpProvider;
import cn.simpmc.ipcheck.reputation.ProxyRadarProvider;
import cn.simpmc.ipcheck.reputation.ProxyCheckProvider;
import cn.simpmc.ipcheck.reputation.ReputationPolicy;
import cn.simpmc.ipcheck.reputation.ReputationProbe;
import cn.simpmc.ipcheck.reputation.ReputationProvider;
import cn.simpmc.ipcheck.reputation.ReputationService;
import cn.simpmc.ipcheck.reputation.ReputationResult;
import cn.simpmc.ipcheck.util.IpUtil;
import cn.simpmc.ipcheck.model.AuthProfile;
import cn.simpmc.ipcheck.scan.ScanMatcher;
import cn.simpmc.ipcheck.storage.FindingStore;
import cn.simpmc.ipcheck.storage.LoginAttemptStore;
import cn.simpmc.ipcheck.util.Chat;
import cn.simpmc.ipcheck.util.DisplayNames;
import org.bukkit.scheduler.BukkitTask;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** Folia 26.1.2+ IP rule plugin backed by the AuthMe API. */
public final class IpCheckPlugin extends JavaPlugin {
    /** Bundled providers refreshed from Cloudflare's public API instead of the dataset. */
    private static final java.util.Set<String> CLOUDFLARE_MANAGED = java.util.Set.of("cloudflare", "jdcloud");
    /** Providers the CC0 dataset does not publish; their ASNs come from {@link AsnCatalog}. */
    private static final java.util.Set<String> RIPESTAT_MANAGED = java.util.Set.of("netease", "bytedance",
            "ucloud", "alibaba-cdn", "kingsoft", "hosting-extra", "bulletproof");
    /** Providers whose dataset list misses some of their ASNs; these are merged in. */
    private static final java.util.Map<String, List<Integer>> RIPESTAT_EXTRA = java.util.Map.of(
            "azure", List.of(8068, 8069, 12076),
            "tencent", List.of(132591, 133478));

    private Messages messages;
    private AuthMeBridge authMe;
    private volatile DatacenterDatabase datacenterDatabase;
    private List<String> bundledProviders = List.of();
    private volatile DatacenterGuard datacenterGuard = DatacenterGuard.none();
    private volatile DatacenterGuard registerDatacenterGuard = DatacenterGuard.none();
    private volatile CountryDatabase countryDatabase;
    private volatile CountryGuard countryGuard = CountryGuard.none();
    private volatile CountryGuard registerCountryGuard = CountryGuard.none();
    private volatile ReputationPolicy registerPolicy = ReputationPolicy.none();
    private BukkitTask datacenterTask;
    private Database database;
    private RuleStore ruleStore;
    private AuditStore auditStore;
    private GeoCacheStore geoCacheStore;
    private FindingStore findingStore;
    private LoginAttemptStore loginAttemptStore;
    private volatile BypassList bypassList = BypassList.empty();
    private volatile WhitelistFile whitelist;
    private GeoService geoService;
    private ReputationStore reputationStore;
    private ReputationService reputationService;
    private volatile IpCheckConfig config;
    private volatile RulePolicy policy = RulePolicy.empty();
    private BukkitTask maintenanceTask;
    private ExecutorService backgroundExecutor;
    private final AtomicBoolean scanRunning = new AtomicBoolean();
    private final java.util.concurrent.atomic.AtomicInteger scanDone =
            new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger scanTotal =
            new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger scanHits =
            new java.util.concurrent.atomic.AtomicInteger();
    private volatile long scanStartedAt;
    private volatile ScanResult lastScanResult;
    private volatile long lastScanFinishedAt;
    /** Channel names already validated with 8.8.8.8; only new ones are probed. */
    private volatile java.util.Set<String> selfTestedProviders = java.util.Set.of();

    @Override
    public void onEnable() {
        try {
            saveDefaultConfig();
            migrateConfigFile();
            config = IpCheckConfig.from(getConfig());
            messages = new Messages(this);
            loadWhitelist();
            backgroundExecutor = Executors.newFixedThreadPool(4, task -> {
                Thread thread = new Thread(task, "IPCheck-Background");
                thread.setDaemon(true);
                return thread;
            });
            if (!startAuthMe()) {
                getServer().getPluginManager().disablePlugin(this);
                return;
            }
            datacenterDatabase = loadDatacenterDatabase();
            datacenterGuard = buildDatacenterGuard(config.enforcement().login().hosting());
            registerDatacenterGuard = buildDatacenterGuard(config.enforcement().register().hosting());
            countryDatabase = loadCountryDatabase();
            countryGuard = buildCountryGuard(config.enforcement().login().country());
            registerCountryGuard = buildCountryGuard(config.enforcement().register().country());
            scheduleDatacenterUpdate();
            getLogger().info("数据快照目录：" + datacenterCacheDirectory().toAbsolutePath()
                    + "（把 index.txt 与 <数据源>.txt 放这里即可离线更新）。");
            database = Database.open(new File(getDataFolder(), config.databaseFile()));
            ruleStore = new RuleStore(database);
            auditStore = new AuditStore(database);
            geoCacheStore = new GeoCacheStore(database);
            findingStore = new FindingStore(database);
            loginAttemptStore = new LoginAttemptStore(database);
            geoService = new GeoService(getLogger(), geoCacheStore, () -> config.geo());
            reputationStore = new ReputationStore(database);
            reputationService = new ReputationService(getLogger(), reputationStore);
            applyReputationConfig();
            reputationService.preload();
            policy = RulePolicy.from(ruleStore.list().join(), config.whitelistEnabled(), config.blacklistEnabled());

            getServer().getPluginManager().registerEvents(new LoginListener(this), this);
            getServer().getPluginManager().registerEvents(new cn.simpmc.ipcheck.listener.RegisterListener(this), this);
            PluginCommand command = Objects.requireNonNull(getCommand("ipcheck"), "ipcheck command");
            IpCheckCommand executor = new IpCheckCommand(this);
            command.setExecutor(executor);
            command.setTabCompleter(executor);

            scheduleMaintenance();
            getLogger().info("SimpMC-IPCheck 已启用（注册IP检查："
                    + (config.checkRegistrationIp() ? "开" : "关")
                    + "，IP白名单模式：" + (config.whitelistEnabled() ? "开" : "关")
                    + "，机房拦截：" + (config.builtin().enabled() ? "开" : "关")
                    + "，归属地查询：" + (config.geo().enabled() ? "开" : "关") + "）。");
        } catch (Throwable throwable) {
            getLogger().log(Level.SEVERE, "SimpMC-IPCheck 启动失败", throwable);
            getServer().getPluginManager().disablePlugin(this);
        }
    }

    /** Appends sections that this version added, leaving the user's file untouched. */
    private void migrateConfigFile() {
        File file = new File(getDataFolder(), "config.yml");
        if (!file.isFile()) {
            return;
        }
        int bundledVersion = 1;
        try (InputStream defaults = getResource("config.yml")) {
            if (defaults != null) {
                org.bukkit.configuration.file.YamlConfiguration bundled =
                        new org.bukkit.configuration.file.YamlConfiguration();
                try (java.io.Reader reader = new java.io.InputStreamReader(defaults, StandardCharsets.UTF_8)) {
                    bundled.load(reader);
                }
                bundledVersion = Math.max(1, bundled.getInt("config-version", 1));
            }
        } catch (java.io.IOException | org.bukkit.configuration.InvalidConfigurationException exception) {
            getLogger().log(Level.WARNING, "读取内置 config.yml 失败", exception);
        }
        int userVersion = getConfig().getInt("config-version", 1);
        try (InputStream defaults = getResource("config.yml")) {
            boolean changed = defaults != null && ConfigMigrator.migrate(file.toPath(), defaults);
            if (userVersion < bundledVersion) {
                writeConfigVersion(file.toPath(), bundledVersion);
                changed = true;
                getLogger().info("config.yml 已自动更新到 v" + bundledVersion + "（保留原有配置值）。");
            } else if (changed) {
                getLogger().info("config.yml 已追加新版配置项（原有内容未改动）。");
            }
            if (changed) {
                reloadConfig();
            }
        } catch (java.io.IOException exception) {
            getLogger().log(Level.WARNING, "config.yml 自动迁移失败，请手动对照默认配置补齐。", exception);
        }
    }

    /** Rewrites (or appends) the top-level {@code config-version} line. */
    private static void writeConfigVersion(Path file, int version) throws java.io.IOException {
        List<String> lines = new ArrayList<>(java.nio.file.Files.readAllLines(file, StandardCharsets.UTF_8));
        boolean replaced = false;
        for (int index = 0; index < lines.size(); index++) {
            if (lines.get(index).startsWith("config-version:")) {
                lines.set(index, "config-version: " + version);
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            lines.add("config-version: " + version);
        }
        java.nio.file.Files.write(file, lines, StandardCharsets.UTF_8);
    }

    private boolean startAuthMe() {
        if (getServer().getPluginManager().getPlugin("AuthMe") == null) {
            getLogger().severe("未安装 AuthMe，本插件依赖 AuthMe 读取玩家 IP 历史。");
            return false;
        }
        authMe = new AuthMeBridge(this);
        if (!authMe.enable()) {
            getLogger().severe("AuthMe API 尚未就绪，无法读取玩家 IP，插件已停用。");
            return false;
        }
        return true;
    }

    @Override
    public void onDisable() {
        if (maintenanceTask != null) {
            maintenanceTask.cancel();
            maintenanceTask = null;
        }
        if (datacenterTask != null) {
            datacenterTask.cancel();
            datacenterTask = null;
        }
        if (geoService != null) {
            geoService.close();
            geoService = null;
        }
        if (reputationService != null) {
            reputationService.close();
            reputationService = null;
        }
        if (backgroundExecutor != null) {
            backgroundExecutor.shutdownNow();
            backgroundExecutor = null;
        }
        if (database != null) {
            database.close();
            database = null;
        }
        ruleStore = null;
        auditStore = null;
        geoCacheStore = null;
        findingStore = null;
        loginAttemptStore = null;
        bypassList = BypassList.empty();
        whitelist = null;
        reputationStore = null;
        datacenterDatabase = null;
        datacenterGuard = DatacenterGuard.none();
        countryDatabase = null;
        countryGuard = CountryGuard.none();
        authMe = null;
        messages = null;
        config = null;
    }

    public Messages messages() {
        return messages;
    }

    public IpCheckConfig config() {
        return config;
    }

    public AuthMeBridge authMe() {
        return authMe;
    }

    public DatacenterDatabase datacenterDatabase() {
        return datacenterDatabase;
    }

    public DatacenterGuard datacenterGuard() {
        return datacenterGuard;
    }

    public RuleStore ruleStore() {
        return ruleStore;
    }

    public AuditStore auditStore() {
        return auditStore;
    }

    public GeoService geoService() {
        return geoService;
    }

    public ReputationService reputationService() {
        return reputationService;
    }

    public ReputationGuard reputationGuard() {
        ReputationService service = reputationService;
        return service == null ? ReputationGuard.none() : service;
    }

    /** Guard set used when a player registers a new account (enforcement.register). */
    public DatacenterGuard registrationDatacenterGuard() {
        return registerDatacenterGuard;
    }

    public CountryGuard registrationCountryGuard() {
        return registerCountryGuard;
    }

    public ReputationGuard registrationReputationGuard() {
        ReputationService service = reputationService;
        ReputationPolicy current = registerPolicy;
        if (service == null || !current.active()) {
            return ReputationGuard.none();
        }
        return address -> service.denyWith(current, address);
    }

    public ReputationPolicy registrationPolicy() {
        return registerPolicy;
    }

    /**
     * Re-checks the address of a player who just joined by asking the configured
     * proxy APIs in the background, then kicks the player when a channel reports a
     * violation. Cached verdicts are reused, so a repeated join costs no quota.
     */
    public void checkJoinReputation(Player player, String ip) {
        IpCheckConfig current = config;
        ReputationService service = reputationService;
        if (current == null || service == null || !current.reputation().enabled()
                || !current.reputation().checkOnJoin()) {
            return;
        }
        if (service.config().providers().isEmpty()) {
            return;
        }
        UUID uuid = player.getUniqueId();
        String name = player.getName();
        submitAsync(() -> {
            List<ReputationResult> results;
            try {
                results = service.lookupNow(ip, false);
            } catch (RuntimeException exception) {
                getLogger().log(Level.FINE, "进服代理校验失败：" + ip, exception);
                return;
            }
            Optional<ReputationPolicy.Verdict> verdict = service.policy().evaluate(results);
            // The API answers may carry a country even when the bundled table has no
            // record for this address, so re-run the location check with them.
            LoginCheck.Decision location = resolvedCountryDecision(ip, current);
            if (verdict.isEmpty() && location == null) {
                return;
            }
            String kind;
            String detail;
            if (verdict.isPresent()) {
                ReputationPolicy.Verdict hit = verdict.get();
                kind = "REPUTATION";
                detail = DisplayNames.of(hit.provider()) + " " + hit.reason()
                        + (hit.confirmations() > 1 ? "（" + hit.confirmations() + " 个渠道一致）" : "");
            } else {
                kind = "COUNTRY";
                detail = "归属地 " + location.provider();
            }
            boolean bypassed = bypassList.allows(uuid, name);
            Player online = Bukkit.getPlayer(uuid);
            if (online != null && online.hasPermission("ipcheck.bypass")) {
                bypassed = true;
            }
            boolean kick = !bypassed && current.reputation().kickOnJoin();
            if (loginAttemptStore != null && current.audit().recordAttempts()) {
                loginAttemptStore.add(System.currentTimeMillis(), uuid.toString(), name, ip, "current",
                        kind, detail, bypassed || !kick);
            }
            audit(null, bypassed ? "白名单放行" : (kick ? "进服IP拦截" : "进服IP标记"), name,
                    kind + " " + detail);
            if (!kick) {
                getLogger().info("进服复核命中 " + name + "（" + ip + "）：" + detail
                        + (bypassed ? "，白名单放行" : "，仅记录"));
                return;
            }
            Map<String, String> placeholders = new HashMap<>();
            placeholders.put("ip", ip);
            placeholders.put("contact", messages.get("contact"));
            String messageKey;
            if (verdict.isPresent()) {
                placeholders.put("provider", DisplayNames.of(verdict.get().provider()));
                placeholders.put("reason", verdict.get().reason());
                messageKey = "login-denied-reputation";
            } else {
                placeholders.put("country", location.provider());
                placeholders.put("allowed", String.join("、", current.country().allowed()));
                messageKey = "login-denied-country";
            }
            getLogger().info("已踢出 " + name + "（" + ip + "）：" + detail);
            Chat.kick(this, player, messages.format(messageKey, placeholders));
        });
    }

    /**
     * Re-runs the location check now that the API answers are in the cache.
     *
     * @return the denial when the country resolved from the APIs is not allowed
     */
    private LoginCheck.Decision resolvedCountryDecision(String ip, IpCheckConfig current) {
        if (!current.enforcement().login().country()) {
            return null;
        }
        java.net.InetAddress address;
        try {
            address = IpUtil.parse(ip);
        } catch (IllegalArgumentException exception) {
            return null;
        }
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(policy, datacenterGuard,
                ReputationGuard.none(), countryGuard);
        LoginCheck.Decision decision = LoginCheck.inspect(guards, address, System.currentTimeMillis());
        return !decision.allowed() && decision.deny() == RulePolicy.Deny.COUNTRY ? decision : null;
    }

    public RulePolicy policy() {
        return policy;
    }

    /**
     * Accounts that AuthMe last saw on one of this player's addresses (current,
     * registration or last login). Runs off the region threads.
     */
    public CompletableFuture<List<AltMatch>> alts(String playerName, String currentIp) {
        CompletableFuture<List<AltMatch>> result = new CompletableFuture<>();
        submitAsync(() -> {
            try {
                result.complete(altsNow(playerName, currentIp));
            } catch (Throwable throwable) {
                result.completeExceptionally(throwable);
            }
        });
        return result;
    }

    /**
     * Runs work on the plugin's own thread pool. Deliberately not Folia's async
     * scheduler: a slow HTTP call or a database query must never occupy a thread
     * that other plugins (or our own commands) are queued on.
     */
    public void submitAsync(Runnable task) {
        ExecutorService executor = backgroundExecutor;
        if (executor == null) {
            task.run();
            return;
        }
        try {
            executor.execute(task);
        } catch (RejectedExecutionException exception) {
            task.run();
        }
    }

    /** Blocking variant for callers that already run on the async scheduler. */
    public List<AltMatch> altsNow(String playerName, String currentIp) {
        if (authMe == null) {
            return List.of();
        }
        LinkedHashSet<String> addresses = new LinkedHashSet<>();
        if (currentIp != null && !currentIp.isBlank()) {
            addresses.add(currentIp);
        }
        authMe.profile(playerName).ifPresent(profile -> {
            profile.registrationIp().ifPresent(addresses::add);
            profile.lastLoginIp().ifPresent(addresses::add);
        });
        Map<String, AltMatch> matches = new LinkedHashMap<>();
        for (String address : addresses) {
            for (String other : authMe.namesByIp(address)) {
                if (other == null || other.equalsIgnoreCase(playerName)) {
                    continue;
                }
                matches.putIfAbsent(other.toLowerCase(Locale.ROOT) + "|" + address, new AltMatch(other, address));
            }
        }
        return List.copyOf(matches.values());
    }

    public record ScanResult(int accounts, int addresses, int findings, long millis) {
    }

    /**
     * Scans every AuthMe account on the background executor and stores the
     * accounts whose registration or last-login address violates the rules.
     * Returns empty when a scan is already running.
     */
    public Optional<CompletableFuture<ScanResult>> startScan() {
        if (!scanRunning.compareAndSet(false, true)) {
            return Optional.empty();
        }
        CompletableFuture<ScanResult> result = new CompletableFuture<>();
        ExecutorService executor = backgroundExecutor;
        if (executor == null) {
            scanRunning.set(false);
            result.completeExceptionally(new IllegalStateException("plugin is shutting down"));
            return Optional.of(result);
        }
        scanDone.set(0);
        scanTotal.set(0);
        scanHits.set(0);
        scanStartedAt = System.currentTimeMillis();
        executor.execute(() -> {
            try {
                ScanResult scan = scanAuthMe();
                lastScanResult = scan;
                lastScanFinishedAt = System.currentTimeMillis();
                result.complete(scan);
            } catch (Throwable throwable) {
                result.completeExceptionally(throwable);
            } finally {
                scanRunning.set(false);
            }
        });
        return Optional.of(result);
    }

    private ScanResult scanAuthMe() {
        long started = System.currentTimeMillis();
        scanStartedAt = started;
        scanDone.set(0);
        scanHits.set(0);
        // Local guards only: the API is consulted afterwards, and only when the
        // local checks found nothing, so cached verdicts are reused for free.
        LoginCheck.LoginGuards localGuards = new LoginCheck.LoginGuards(policy, datacenterGuard,
                ReputationGuard.none(), countryGuard);
        List<FindingStore.Finding> findings = java.util.Collections.synchronizedList(new ArrayList<>());
        java.util.concurrent.atomic.AtomicInteger accounts = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger addresses = new java.util.concurrent.atomic.AtomicInteger();
        List<String> names = authMe.registeredNames();
        scanTotal.set(names.size());
        // AuthMe lookups and local range checks are independent per account, so a
        // small worker pool does the scan; API calls stay paced by their own limiter.
        int threads = Math.max(2, Math.min(8, Runtime.getRuntime().availableProcessors()));
        ExecutorService pool = Executors.newFixedThreadPool(threads, task -> {
            Thread thread = new Thread(task, "IPCheck-Scan");
            thread.setDaemon(true);
            return thread;
        });
        List<Future<?>> futures = new ArrayList<>(names.size());
        try {
            for (String name : names) {
                futures.add(pool.submit(() -> {
                    try {
                        Optional<AuthProfile> stored = authMe.profile(name);
                        if (stored.isEmpty()) {
                            return;
                        }
                        AuthProfile profile = stored.get();
                        accounts.incrementAndGet();
                        String registrationIp = profile.registrationIp().orElse(null);
                        String lastLoginIp = profile.lastLoginIp().orElse(null);
                        if (registrationIp != null && !registrationIp.isBlank()) {
                            addresses.incrementAndGet();
                        }
                        if (lastLoginIp != null && !lastLoginIp.isBlank()
                                && !lastLoginIp.equals(registrationIp)) {
                            addresses.incrementAndGet();
                        }
                        String uuid = profile.uuid().map(Object::toString).orElse(null);
                        findings.addAll(scanAddress(uuid, profile.name(), registrationIp,
                                ScanMatcher.SOURCE_REGISTER, localGuards, started));
                        findings.addAll(scanAddress(uuid, profile.name(), lastLoginIp,
                                ScanMatcher.SOURCE_LAST_LOGIN, localGuards, started));
                        scanHits.set(findings.size());
                    } catch (RuntimeException exception) {
                        getLogger().log(Level.FINE, "扫描账号失败：" + name, exception);
                    } finally {
                        scanDone.incrementAndGet();
                    }
                }));
            }
            for (Future<?> future : futures) {
                try {
                    future.get();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (java.util.concurrent.ExecutionException exception) {
                    getLogger().log(Level.WARNING, "扫描任务异常", exception.getCause());
                }
            }
        } finally {
            pool.shutdownNow();
        }
        findingStore.replaceAll(new ArrayList<>(findings)).join();
        return new ScanResult(accounts.get(), addresses.get(), findings.size(),
                System.currentTimeMillis() - started);
    }

    public int scanDone() {
        return scanDone.get();
    }

    public int scanTotal() {
        return scanTotal.get();
    }

    public int scanHits() {
        return scanHits.get();
    }

    public long scanStartedAt() {
        return scanStartedAt;
    }

    public boolean isScanRunning() {
        return scanRunning.get();
    }

    public ScanResult lastScanResult() {
        return lastScanResult;
    }

    public long lastScanFinishedAt() {
        return lastScanFinishedAt;
    }

    public ReputationStore reputationStore() {
        return reputationStore;
    }

    /** Local checks first, then the reputation APIs when nothing local matched. */
    private List<FindingStore.Finding> scanAddress(String uuid, String name, String ip, String source,
                                                   LoginCheck.LoginGuards localGuards, long started) {
        if (ip == null || ip.isBlank()) {
            return List.of();
        }
        java.net.InetAddress address;
        try {
            address = IpUtil.parse(ip);
        } catch (IllegalArgumentException exception) {
            return List.of();
        }
        if (IpUtil.isPrivate(address)) {
            return List.of();
        }
        String normalized = IpUtil.normalize(address);
        LoginCheck.Decision local = LoginCheck.inspect(localGuards, address, started);
        ReputationService service = reputationService;
        boolean canQuery = service != null && !service.config().providers().isEmpty();
        // A location that the bundled table cannot resolve is worth asking the APIs
        // for: they often report the country even for brand-new address blocks.
        boolean countryUnknown = !local.allowed()
                && local.deny() == RulePolicy.Deny.COUNTRY
                && ConfiguredCountryGuard.UNKNOWN.equals(local.provider());
        if (!local.allowed() && !(countryUnknown && canQuery)) {
            return List.of(new FindingStore.Finding(uuid, name, normalized, source, local.deny().name(),
                    ScanMatcher.describe(local), started));
        }
        if (!canQuery) {
            return List.of();
        }
        try {
            List<ReputationResult> verdicts = service.lookupNow(normalized, false);
            if (countryUnknown) {
                // The API answers are cached now, so the guard can resolve the country.
                LoginCheck.Decision retried = LoginCheck.inspect(localGuards, address, started);
                if (!retried.allowed()) {
                    return List.of(new FindingStore.Finding(uuid, name, normalized, source,
                            retried.deny().name(), ScanMatcher.describe(retried), started));
                }
            }
            if (!service.policy().active()) {
                return List.of();
            }
            return service.policy().evaluate(verdicts)
                    .map(verdict -> List.of(new FindingStore.Finding(uuid, name, normalized, source,
                            "REPUTATION", DisplayNames.of(verdict.provider()) + " " + verdict.reason()
                                    + (verdict.confirmations() > 1
                                            ? "（" + verdict.confirmations() + " 个渠道一致）" : ""),
                            started)))
                    .orElse(List.of());
        } catch (RuntimeException exception) {
            getLogger().log(Level.FINE, "扫描时查询代理检测失败：" + normalized, exception);
            return List.of();
        }
    }

    public FindingStore findingStore() {
        return findingStore;
    }

    public LoginAttemptStore loginAttemptStore() {
        return loginAttemptStore;
    }

    public BypassList bypassList() {
        return bypassList;
    }

    public WhitelistFile whitelist() {
        return whitelist;
    }

    /** Rebuilds the matcher after the whitelist file changed. */
    public void refreshBypassList() {
        WhitelistFile current = whitelist;
        if (current != null) {
            bypassList = current.toBypassList();
        }
    }

    private java.nio.file.Path whitelistFile() {
        return getDataFolder().toPath().resolve("whitelist.yml");
    }

    private WhitelistFile readWhitelist() {
        java.nio.file.Path target = whitelistFile();
        java.nio.file.Path legacy = getDataFolder().toPath().resolve("bypass.yml");
        if (!java.nio.file.Files.isRegularFile(target) && java.nio.file.Files.isRegularFile(legacy)) {
            try {
                java.nio.file.Files.move(legacy, target);
                getLogger().info("已把旧的白名单文件 bypass.yml 重命名为 whitelist.yml。");
            } catch (java.io.IOException exception) {
                getLogger().log(Level.WARNING, "旧白名单文件重命名失败，请手动改成 whitelist.yml。", exception);
            }
        }
        WhitelistFile loaded = new WhitelistFile(whitelistFile());
        try {
            loaded.load();
        } catch (java.io.IOException exception) {
            getLogger().log(Level.WARNING, "白名单文件读取失败，本次按空名单处理。", exception);
        }
        return loaded;
    }

    private void loadWhitelist() {
        WhitelistFile loaded = readWhitelist();
        whitelist = loaded;
        bypassList = loaded.toBypassList();
    }

    /** Rebuilds the in-memory rule snapshot after a rule change. */
    public void refreshPolicy() {
        IpCheckConfig current = config;
        if (current == null) {
            return;
        }
        ruleStore.list().thenAccept(rules -> policy = RulePolicy.from(rules, current.whitelistEnabled(),
                        current.blacklistEnabled()))
                .exceptionally(throwable -> {
                    getLogger().log(Level.WARNING, "规则重载失败，继续使用旧规则。", throwable);
                    return null;
                });
    }

    /** Reloads config.yml, messages.yml and the rule snapshot. */
    public CompletableFuture<Void> reloadAll() {
        CompletableFuture<Void> result = new CompletableFuture<>();
        submitAsync(() -> {
            try {
                // Pick up sections/version this build added since the last start.
                migrateConfigFile();
                reloadConfig();
                IpCheckConfig replacement = IpCheckConfig.from(getConfig());
                Map<String, String> loaded = messages.loadAndMerge();
                RulePolicy rebuilt = RulePolicy.from(ruleStore.list().join(), replacement.whitelistEnabled(),
                        replacement.blacklistEnabled());
                DatacenterDatabase reloadedDatacenter = loadDatacenterDatabase();
                CountryDatabase reloadedCountry = loadCountryDatabase();
                WhitelistFile reloadedWhitelist = readWhitelist();
                Bukkit.getScheduler().runTask(this, () -> {
                    config = replacement;
                    messages.replace(loaded);
                    policy = rebuilt;
                    datacenterDatabase = reloadedDatacenter;
                    countryDatabase = reloadedCountry;
                    whitelist = reloadedWhitelist;
                    bypassList = reloadedWhitelist.toBypassList();
                    datacenterGuard = buildDatacenterGuard(replacement.enforcement().login().hosting());
                    registerDatacenterGuard = buildDatacenterGuard(replacement.enforcement().register().hosting());
                    countryGuard = buildCountryGuard(replacement.enforcement().login().country());
                    registerCountryGuard = buildCountryGuard(replacement.enforcement().register().country());
                    applyReputationConfig();
                    scheduleDatacenterUpdate();
                    result.complete(null);
                });
            } catch (Throwable throwable) {
                result.completeExceptionally(throwable);
            }
        });
        return result;
    }

    /** Writes an audit entry; {@code sender} may be null for server-side actions. */
    public void audit(CommandSender sender, String action, String target, String detail) {
        IpCheckConfig current = config;
        if (current == null || !current.audit().enabled() || auditStore == null) {
            return;
        }
        String actorName = "system";
        String actorUuid = null;
        if (sender instanceof Player player) {
            actorName = player.getName();
            actorUuid = player.getUniqueId().toString();
        } else if (sender != null) {
            actorName = current.consoleName();
        }
        try {
            auditStore.add(System.currentTimeMillis(), actorUuid, actorName, action, target, detail);
        } catch (RuntimeException exception) {
            getLogger().log(Level.FINE, "审计记录写入失败", exception);
        }
    }

    /** Alerts staff that a joining account shares an address with other accounts. */
    public void notifyStaff(Player source, String ip, List<AltMatch> accounts) {
        IpCheckConfig current = config;
        if (current == null || accounts.isEmpty()) {
            return;
        }
        Map<String, String> placeholders = new HashMap<>();
        placeholders.put("player", source.getName());
        placeholders.put("ip", ip);
        placeholders.put("count", String.valueOf(accounts.size()));
        placeholders.put("accounts", accounts.stream().map(AltMatch::name).limit(5)
                .collect(Collectors.joining(", ")));
        String message = messages.prefixed("alert-join", placeholders);
        try {
            Bukkit.getScheduler().runTask(this, () -> {
                for (Player online : Bukkit.getOnlinePlayers()) {
                    if (!online.getUniqueId().equals(source.getUniqueId())
                            && online.hasPermission("ipcheck.notify")) {
                        Chat.send(this, online, message);
                    }
                }
            });
        } catch (RuntimeException ignored) {
            // The plugin is shutting down.
        }
        if (current.alts().alertConsole()) {
            getLogger().info(ChatColor.stripColor(message));
        }
    }

    private DatacenterDatabase loadDatacenterDatabase() {
        bundledProviders = bundledProviderNames();
        Map<String, List<String>> ranges;
        String origin;
        var saved = DatacenterFiles.read(datacenterCacheDirectory());
        if (saved.isPresent()) {
            ranges = saved.get().ranges();
            origin = saved.get().fetchedAt() > 0
                    ? "已刷新 " + Instant.ofEpochMilli(saved.get().fetchedAt())
                    : "本地快照";
        } else {
            ranges = readBundledRanges();
            origin = "内置快照";
        }
        DatacenterDatabase loaded = buildDatabase(ranges);
        getLogger().info("已加载 " + loaded.rangeCount() + " 条机房/代理网段，共 "
                + loaded.providers().size() + " 个数据源（来源：" + origin + "）。");
        return loaded;
    }

    private List<String> bundledProviderNames() {
        List<String> names = new ArrayList<>();
        for (String line : readResource("datacenter/" + DatacenterFiles.INDEX)) {
            String provider = line.replace("\uFEFF", "").trim();
            if (!provider.isEmpty() && !provider.startsWith("#")) {
                names.add(provider);
            }
        }
        return List.copyOf(names);
    }

    private Map<String, List<String>> readBundledRanges() {
        Map<String, List<String>> ranges = new LinkedHashMap<>();
        for (String provider : bundledProviders) {
            List<String> lines = readResource("datacenter/" + provider + ".txt");
            if (lines.isEmpty()) {
                getLogger().warning("内置数据缺少数据源「" + provider + "」的网段文件。");
                continue;
            }
            ranges.put(provider, lines);
        }
        return ranges;
    }

    private static DatacenterDatabase buildDatabase(Map<String, List<String>> ranges) {
        DatacenterDatabase.Builder builder = DatacenterDatabase.builder();
        ranges.forEach(builder::addAll);
        return builder.build();
    }

    private Path datacenterCacheDirectory() {
        return getDataFolder().toPath().resolve("datacenter");
    }

    private void scheduleDatacenterUpdate() {
        if (datacenterTask != null) {
            datacenterTask.cancel();
            datacenterTask = null;
        }
        IpCheckConfig current = config;
        if (current == null || !current.builtin().update().enabled()) {
            return;
        }
        long intervalMillis = current.builtin().update().intervalHours() * 3_600_000L;
        long last = DatacenterFiles.lastUpdate(datacenterCacheDirectory());
        long age = last > 0L ? System.currentTimeMillis() - last : Long.MAX_VALUE;
        long waitMillis = age < intervalMillis ? intervalMillis - age : 60_000L;
        long delayTicks = Math.max(20L, waitMillis / 50L);
        long intervalTicks = Math.max(20L, intervalMillis / 50L);
        datacenterTask = Bukkit.getScheduler().runTaskTimer(this,
                this::refreshDatacenterAsync, delayTicks, intervalTicks);
    }

    private record Download(Map<String, List<String>> ranges, List<String> failed, String source, int refreshed) {
    }

    private void refreshDatacenterAsync() {
        ExecutorService executor = backgroundExecutor;
        if (executor == null) {
            return;
        }
        executor.execute(() -> {
            IpCheckConfig current = config;
            if (current == null) {
                return;
            }
            try {
                Download download = downloadDatacenter(current.builtin().update());
                int total = bundledProviders.size();
                int failed = download.failed().size();
                if (failed > 0) {
                    getLogger().warning("数据源下载失败 " + failed + "/" + total
                            + "，以下沿用内置数据：" + String.join("、", download.failed()));
                }
                if (download.refreshed() == 0) {
                    getLogger().warning("所有数据源都未能刷新，保留当前快照。");
                    return;
                }
                if (download.refreshed() * 2 < total) {
                    getLogger().warning("本轮仅刷新了 " + download.refreshed() + "/" + total
                            + " 个数据源，保留当前快照。");
                    return;
                }
                Map<String, List<String>> ranges = download.ranges();
                // Providers that failed this round keep their last known ranges
                // instead of silently disappearing from the snapshot.
                for (String provider : bundledProviders) {
                    if (ranges.containsKey(provider)) {
                        continue;
                    }
                    List<String> lines = readResource("datacenter/" + provider + ".txt");
                    if (!lines.isEmpty()) {
                        ranges.put(provider, lines);
                    }
                }
                DatacenterDatabase database = buildDatabase(ranges);
                DatacenterFiles.write(datacenterCacheDirectory(), ranges, System.currentTimeMillis());
                Bukkit.getScheduler().runTask(this, () -> {
                    datacenterDatabase = database;
                    datacenterGuard = buildDatacenterGuard(config.enforcement().login().hosting());
                    registerDatacenterGuard = buildDatacenterGuard(config.enforcement().register().hosting());
                    getLogger().info("数据源已刷新：" + database.rangeCount() + " 条网段 / "
                            + database.providers().size() + " 个数据源（下载成功 " + (total - failed) + "/" + total
                            + "，来源：" + download.source() + "）。");
                });
            } catch (Throwable throwable) {
                getLogger().log(Level.WARNING, "数据源刷新失败，保留当前快照。", throwable);
            }
        });
    }

    private Download downloadDatacenter(IpCheckConfig.Builtin.Update update) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(Math.min(5L, Math.max(3, update.timeoutSeconds()))))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        List<String> sources = new ArrayList<>();
        addSource(sources, update.baseUrl());
        update.fallbackUrls().forEach(url -> addSource(sources, url));

        List<String> providers = new ArrayList<>();
        for (String provider : bundledProviders) {
            if (!CLOUDFLARE_MANAGED.contains(provider) && !RIPESTAT_MANAGED.contains(provider)) {
                providers.add(provider);
            }
        }
        Map<String, Integer> deadSources = new ConcurrentHashMap<>();
        Map<String, Integer> hits = new ConcurrentHashMap<>();
        Map<String, List<String>> ranges = new LinkedHashMap<>();
        List<String> failed = new ArrayList<>();
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(6, Math.max(1, providers.size())));
        try {
            Map<String, Future<List<String>>> futures = new LinkedHashMap<>();
            for (String provider : providers) {
                futures.put(provider, pool.submit(() -> fetchProvider(client, provider, sources, deadSources,
                        hits, update.timeoutSeconds())));
            }
            for (Map.Entry<String, Future<List<String>>> entry : futures.entrySet()) {
                List<String> lines;
                try {
                    lines = entry.getValue().get(update.timeoutSeconds() * 3L + 10L, TimeUnit.SECONDS);
                } catch (Exception exception) {
                    lines = List.of();
                }
                if (lines.isEmpty()) {
                    failed.add(entry.getKey());
                } else {
                    ranges.put(entry.getKey(), lines);
                }
            }
        } finally {
            pool.shutdownNow();
        }
        int refreshed = ranges.size();
        if (update.cloudflare()) {
            fetchCloudflare(client, ranges, update.timeoutSeconds());
        } else {
            for (String provider : CLOUDFLARE_MANAGED) {
                List<String> lines = readResource("datacenter/" + provider + ".txt");
                if (!lines.isEmpty()) {
                    ranges.put(provider, lines);
                }
            }
        }
        fetchRipEstat(client, ranges, update.timeoutSeconds());
        String source = hits.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey)
                .orElse("none");
        return new Download(ranges, failed, source, refreshed);
    }

    /** Resolves the announced prefixes of the ASNs the CC0 dataset does not cover. */
    private void fetchRipEstat(HttpClient client, Map<String, List<String>> ranges, int timeoutSeconds) {
        RIPESTAT_EXTRA.forEach((provider, asns) -> {
            List<String> lines = new ArrayList<>(ranges.getOrDefault(provider, List.of()));
            for (Integer asn : asns) {
                lines.addAll(fetchAnnouncedPrefixes(client, asn, timeoutSeconds));
            }
            if (!lines.isEmpty()) {
                ranges.put(provider, lines);
            }
        });
        for (String provider : RIPESTAT_MANAGED) {
            List<String> lines = new ArrayList<>();
            for (Integer asn : AsnCatalog.asnsOf(provider)) {
                lines.addAll(fetchAnnouncedPrefixes(client, asn, timeoutSeconds));
            }
            if (lines.isEmpty()) {
                getLogger().warning("RIPEstat 未返回「" + provider + "」的网段，沿用内置数据。");
            } else {
                ranges.put(provider, lines);
            }
        }
    }

    private List<String> fetchAnnouncedPrefixes(HttpClient client, int asn, int timeoutSeconds) {
        String url = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS" + asn;
        String body = fetchBody(client, url, timeoutSeconds);
        if (body == null) {
            return List.of();
        }
        try {
            JsonObject data = JsonParser.parseString(body).getAsJsonObject().getAsJsonObject("data");
            List<String> lines = new ArrayList<>();
            data.getAsJsonArray("prefixes").forEach(element -> {
                JsonObject item = element.getAsJsonObject();
                if (item.has("prefix") && !item.get("prefix").isJsonNull()) {
                    lines.add(item.get("prefix").getAsString());
                }
            });
            return lines;
        } catch (RuntimeException exception) {
            getLogger().log(Level.FINE, "RIPEstat 查询 AS" + asn + " 失败", exception);
            return List.of();
        }
    }

    private List<String> fetchProvider(HttpClient client, String provider, List<String> sources,
                                       Map<String, Integer> deadSources, Map<String, Integer> hits,
                                       int timeoutSeconds) {
        String path = "/" + provider + "/" + provider + "_ips_merged.txt";
        for (String source : sources) {
            if (deadSources.getOrDefault(source, 0) > 0) {
                continue;
            }
            List<String> lines = fetchLines(client, source + path, timeoutSeconds);
            if (!lines.isEmpty()) {
                hits.merge(source, 1, Integer::sum);
                return lines;
            }
            // A source that fails once is skipped for the rest of this round,
            // otherwise every provider would wait for the same unreachable host.
            deadSources.merge(source, 1, Integer::sum);
        }
        return List.of();
    }

    private static void addSource(List<String> sources, String url) {
        String normalized = url == null ? "" : url.trim().replaceAll("/+$", "");
        if (!normalized.isEmpty() && !sources.contains(normalized)) {
            sources.add(normalized);
        }
    }

    private void fetchCloudflare(HttpClient client, Map<String, List<String>> ranges, int timeoutSeconds) {
        try {
            String body = fetchBody(client, "https://api.cloudflare.com/client/v4/ips", timeoutSeconds);
            if (body != null) {
                JsonObject result = JsonParser.parseString(body).getAsJsonObject().getAsJsonObject("result");
                List<String> lines = new ArrayList<>();
                result.getAsJsonArray("ipv4_cidrs").forEach(element -> lines.add(element.getAsString()));
                result.getAsJsonArray("ipv6_cidrs").forEach(element -> lines.add(element.getAsString()));
                if (!lines.isEmpty()) {
                    ranges.put("cloudflare", lines);
                }
            }
            String jdCloud = fetchBody(client, "https://api.cloudflare.com/client/v4/ips?networks=jdcloud",
                    timeoutSeconds);
            if (jdCloud != null) {
                JsonObject result = JsonParser.parseString(jdCloud).getAsJsonObject().getAsJsonObject("result");
                List<String> lines = new ArrayList<>();
                result.getAsJsonArray("jdcloud_cidrs").forEach(element -> lines.add(element.getAsString()));
                if (!lines.isEmpty()) {
                    ranges.put("jdcloud", lines);
                }
            }
        } catch (RuntimeException exception) {
            getLogger().log(Level.WARNING, "Cloudflare / JD 云网段刷新失败", exception);
        }
    }

    private List<String> fetchLines(HttpClient client, String url, int timeoutSeconds) {
        String body = fetchBody(client, url, timeoutSeconds);
        return body == null ? List.of()
                : body.lines().map(String::trim).filter(line -> !line.isEmpty()).toList();
    }

    private String fetchBody(HttpClient client, String url, int timeoutSeconds) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(timeoutSeconds))
                    .header("User-Agent", "SimpMC-IPCheck")
                    .GET()
                    .build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            return response.statusCode() == 200 ? response.body() : null;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception exception) {
            getLogger().log(Level.FINE, "下载失败：" + url, exception);
            return null;
        }
    }

    private List<String> readResource(String path) {
        InputStream stream = getResource(path);
        if (stream == null) {
            return List.of();
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            return reader.lines().map(line -> line.replace("\uFEFF", "")).toList();
        } catch (java.io.IOException exception) {
            getLogger().log(Level.WARNING, "读取内置资源失败：" + path, exception);
            return List.of();
        }
    }

    private DatacenterGuard buildDatacenterGuard(boolean hostingAllowed) {
        IpCheckConfig current = config;
        if (datacenterDatabase == null || current == null) {
            return DatacenterGuard.none();
        }
        List<String> providers = new ArrayList<>(current.builtin().blockProviders());
        providers.addAll(AsnCatalog.providersOf(current.blockAsns()));
        var unknownAsns = AsnCatalog.unknownAsns(current.blockAsns());
        if (!unknownAsns.isEmpty()) {
            getLogger().warning("以下 ASN 不在内置目录中，无法匹配：" + unknownAsns);
        }
        for (String provider : providers) {
            if (!datacenterDatabase.providers().contains(provider)) {
                getLogger().warning("未知的数据源「" + provider + "」，请检查 datacenter/index.txt。");
            }
        }
        return new ConfiguredDatacenterGuard(datacenterDatabase,
                current.builtin().enabled() && hostingAllowed, providers);
    }

    private CountryDatabase loadCountryDatabase() {
        Map<String, List<String>> ranges = new LinkedHashMap<>();
        java.io.InputStream raw = getResource("country/all.txt.gz");
        if (raw == null) {
            getLogger().warning("内置国家/地区数据缺失（country/all.txt.gz），国家检查将无法识别任何地址。");
            return CountryDatabase.from(ranges);
        }
        try (java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(
                new java.util.zip.GZIPInputStream(raw), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                int split = line.lastIndexOf(' ');
                if (split <= 0) {
                    continue;
                }
                String cidr = line.substring(0, split).trim();
                String code = line.substring(split + 1).trim().toUpperCase(Locale.ROOT);
                if (!cidr.isEmpty() && !code.isEmpty()) {
                    ranges.computeIfAbsent(code, key -> new ArrayList<>()).add(cidr);
                }
            }
        } catch (java.io.IOException exception) {
            getLogger().log(Level.SEVERE, "读取内置国家/地区数据失败", exception);
        }
        CountryDatabase loaded = CountryDatabase.from(ranges);
        getLogger().info("已加载 " + loaded.rangeCount() + " 条国家/地区网段，共 "
                + loaded.countries().size() + " 个地区。");
        return loaded;
    }

    private CountryGuard buildCountryGuard(boolean enabled) {
        IpCheckConfig current = config;
        CountryDatabase database = countryDatabase;
        if (current == null || database == null) {
            return CountryGuard.none();
        }
        if (current.country().allowed().isEmpty()) {
            getLogger().warning("country.allowed 为空，已跳过国家检查（否则所有玩家都无法登录）。");
            return CountryGuard.none();
        }
        for (String code : current.country().allowed()) {
            String normalized = code == null ? "" : code.trim().toUpperCase(Locale.ROOT);
            if (!normalized.isEmpty() && !database.countries().contains(normalized)) {
                getLogger().warning("country.allowed 中的「" + code + "」没有内置网段，"
                        + "可用地区：" + database.countries());
            }
        }
        // When APNIC has no record for an address, trust the country reported by a
        // cached proxy API verdict instead of treating it as unknown.
        return new ConfiguredCountryGuard(database, enabled, current.country().allowed(),
                ip -> {
                    ReputationService service = reputationService;
                    return service == null ? Optional.empty() : service.countryOf(ip);
                });
    }

    public CountryDatabase countryDatabase() {
        return countryDatabase;
    }

    public CountryGuard countryGuard() {
        return countryGuard;
    }

    private void applyReputationConfig() {
        IpCheckConfig current = config;
        ReputationService service = reputationService;
        if (current == null || service == null) {
            return;
        }
        IpCheckConfig.Reputation settings = current.reputation();
        List<ReputationProvider> providers = new ArrayList<>();
        if (settings.enabled()) {
            if (settings.iphub().enabled()) {
                String key = settings.iphub().apiKey();
                if (key == null || key.isBlank()) {
                    getLogger().warning("reputation.iphub.enabled 为 true 但 api-key 为空，已跳过 IPHub。");
                } else {
                    providers.add(new IpHubProvider(key.trim()));
                }
            }
            if (settings.proxyradar().enabled()) {
                String key = settings.proxyradar().apiKey();
                if (key == null || key.isBlank()) {
                    getLogger().warning("reputation.proxyradar.enabled 为 true 但 api-key 为空，已跳过 ProxyRadar。");
                } else {
                    providers.add(new ProxyRadarProvider(key.trim()));
                }
            }
            if (settings.cloudflareAsn().enabled()) {
                String token = settings.cloudflareAsn().apiKey();
                if (token == null || token.isBlank()) {
                    getLogger().warning("reputation.cloudflare-asn.enabled 为 true 但 api-token 为空，已跳过 ASN 查询。");
                } else {
                    providers.add(new CloudflareAsnProvider(token.trim()));
                }
            }
            if (settings.proxycheck().enabled()) {
                String key = settings.proxycheck().apiKey();
                if (key == null || key.isBlank()) {
                    getLogger().warning("reputation.proxycheck.enabled 为 true 但 api-key 为空，已跳过 proxycheck。");
                } else {
                    providers.add(new ProxyCheckProvider(key.trim()));
                }
            }
            if (settings.isproxyip().enabled()) {
                String key = settings.isproxyip().apiKey();
                if (key == null || key.isBlank()) {
                    getLogger().warning("reputation.isproxyip.enabled 为 true 但 api-key 为空，已跳过 isproxyip。");
                } else {
                    providers.add(new IsProxyIpProvider(key.trim()));
                }
            }
            if (settings.ipinfo().enabled()) {
                String token = settings.ipinfo().token();
                if (token == null || token.isBlank()) {
                    getLogger().warning("reputation.ipinfo.enabled 为 true 但 api-token 为空，已跳过 ipinfo。");
                } else {
                    providers.add(new IpInfoProvider(token.trim(), settings.ipinfo().lite()
                            ? IpInfoProvider.Plan.LITE
                            : IpInfoProvider.Plan.FULL));
                }
            }
        }
        IpCheckConfig.Checks loginChecks = current.enforcement().login();
        IpCheckConfig.Checks registerChecks = current.enforcement().register();
        ReputationPolicy policy = settings.enabled()
                ? ReputationPolicy.of(loginChecks.proxy(), loginChecks.vpn(), loginChecks.hosting(),
                        loginChecks.tor(), loginChecks.publicProxy(), current.blockAsns(),
                        settings.minConfirmations())
                : ReputationPolicy.none();
        registerPolicy = settings.enabled()
                ? ReputationPolicy.of(registerChecks.proxy(), registerChecks.vpn(), registerChecks.hosting(),
                        registerChecks.tor(), registerChecks.publicProxy(), current.blockAsns(),
                        settings.minConfirmations())
                : ReputationPolicy.none();
        service.apply(new ReputationService.Config(List.copyOf(providers), policy, settings.cacheSeconds(),
                settings.requestIntervalMs(), settings.stopOnBlock()));
        if (!providers.isEmpty()) {
            getLogger().info("代理检测源：" + providers.stream().map(ReputationProvider::name)
                    .collect(Collectors.joining("、")));
            List<ReputationProvider> newlyAdded = providers.stream()
                    .filter(provider -> !selfTestedProviders.contains(provider.name()))
                    .toList();
            selfTestedProviders = java.util.Set.copyOf(providers.stream()
                    .map(ReputationProvider::name).toList());
            if (!newlyAdded.isEmpty()) {
                runReputationSelfTest(newlyAdded);
            }
        } else {
            selfTestedProviders = java.util.Set.of();
        }
        List<Integer> remoteOnly = AsnCatalog.withoutLocalRanges(current.blockAsns());
        if (!remoteOnly.isEmpty() && providers.isEmpty()) {
            getLogger().info("ASN " + remoteOnly + " 没有内置段表，且未启用任何代理检测源，暂时无法匹配。");
        }
    }

    /**
     * After a channel is configured, sends one live request for 8.8.8.8 to every
     * enabled provider and logs whether the answer looks usable. Runs off the
     * main thread; the result is for the console, players are never affected.
     */
    private void runReputationSelfTest(List<ReputationProvider> newlyAdded) {
        ReputationService service = reputationService;
        if (service == null) {
            return;
        }
        submitAsync(() -> {
            try {
                List<ReputationProbe.Outcome> outcomes = service.probe("8.8.8.8", newlyAdded)
                        .result().join();
                for (ReputationProbe.Outcome outcome : outcomes) {
                    String name = DisplayNames.of(outcome.provider());
                    if (!outcome.success()) {
                        getLogger().warning("渠道自检 8.8.8.8 → " + name + " 失败：" + outcome.error());
                    }
                    // Success stays silent: only a broken channel is worth a console line.
                }
            } catch (RuntimeException exception) {
                getLogger().log(Level.WARNING, "渠道自检失败", exception);
            }
        });
    }

    private void scheduleMaintenance() {
        if (maintenanceTask != null) {
            maintenanceTask.cancel();
        }
        maintenanceTask = Bukkit.getScheduler().runTaskTimer(this, this::runMaintenance,
                20L * 60L, 20L * 300L);
    }

    private void runMaintenance() {
        IpCheckConfig current = config;
        if (current == null) {
            return;
        }
        long now = System.currentTimeMillis();
        submitAsync(() -> {
            try {
                if (current.audit().enabled() && current.audit().retentionDays() > 0) {
                    auditStore.purgeBefore(now - current.auditRetentionMillis()).join();
                }
                long geoThreshold = now - Math.max(current.geo().cacheSeconds(), 86_400L) * 1000L;
                geoCacheStore.purgeBefore(geoThreshold).join();
                long reputationThreshold = now
                        - Math.max(current.reputation().cacheSeconds(), 43_200L) * 1000L;
                reputationStore.purgeBefore(reputationThreshold).join();
                if (current.audit().recordAttempts() && current.audit().retentionDays() > 0) {
                    loginAttemptStore.purgeBefore(now - current.auditRetentionMillis()).join();
                }
                if (ruleStore.purgeExpired(now).join() > 0) {
                    refreshPolicy();
                }
            } catch (Throwable throwable) {
                getLogger().log(Level.WARNING, "定时维护任务失败", throwable);
            }
        });
    }
}
