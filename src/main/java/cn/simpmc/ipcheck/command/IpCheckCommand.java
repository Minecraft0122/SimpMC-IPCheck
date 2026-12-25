package cn.simpmc.ipcheck.command;

import java.net.InetAddress;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;
import java.util.stream.Collectors;

import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;
import org.bukkit.scheduler.BukkitTask;

import cn.simpmc.ipcheck.IpCheckPlugin;
import cn.simpmc.ipcheck.authme.AuthMeBridge;
import cn.simpmc.ipcheck.datacenter.AsnCatalog;
import cn.simpmc.ipcheck.datacenter.DatacenterDatabase;
import cn.simpmc.ipcheck.country.CountryDatabase;
import cn.simpmc.ipcheck.model.AltMatch;
import cn.simpmc.ipcheck.model.AuditEntry;
import cn.simpmc.ipcheck.model.AuthProfile;
import cn.simpmc.ipcheck.model.GeoInfo;
import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.model.RuleType;
import cn.simpmc.ipcheck.reputation.ReputationResult;
import cn.simpmc.ipcheck.reputation.ReputationService;
import cn.simpmc.ipcheck.util.DisplayNames;
import cn.simpmc.ipcheck.reputation.ReputationPolicy;
import cn.simpmc.ipcheck.reputation.ReputationProbe;
import cn.simpmc.ipcheck.rules.RulePolicy;
import cn.simpmc.ipcheck.storage.FindingStore;
import cn.simpmc.ipcheck.storage.LoginAttemptStore;
import cn.simpmc.ipcheck.whitelist.WhitelistFile;
import cn.simpmc.ipcheck.service.Messages;
import cn.simpmc.ipcheck.util.Cidr;
import cn.simpmc.ipcheck.util.Chat;
import cn.simpmc.ipcheck.util.IpUtil;

/** {@code /ipcheck} command tree. All AuthMe and storage work runs off-region. */
public final class IpCheckCommand implements TabExecutor {
    private static final int PAGE_SIZE = 10;
    private static final DateTimeFormatter TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());
    private static final List<String> SUBCOMMANDS = List.of(
            "help", "alts", "ip", "check", "rules", "block", "unblock", "allow", "unallow", "audit",
            "geo", "scan", "findings", "attempts", "whitelist", "bypass", "白名单", "reload",
            "status", "状态", "purge", "注销");

    private final IpCheckPlugin plugin;

    public IpCheckCommand(IpCheckPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        long started = System.nanoTime();
        try {
            dispatch(sender, args);
        } finally {
            long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
            if (elapsedMs > 50L) {
                // Anything above this means the region thread was busy elsewhere.
                plugin.getLogger().warning("命令 /ipcheck " + (args.length == 0 ? "help" : args[0])
                        + " 的地区线程处理耗时 " + elapsedMs + "ms");
            }
        }
        return true;
    }

    private void dispatch(CommandSender sender, String[] args) {
        if (args.length == 0) {
            sendHelp(sender);
            return;
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "help", "?", "帮助" -> sendHelp(sender);
            case "alts", "alt", "小号" -> require(sender, "ipcheck.alts", () -> handleAlts(sender, args));
            case "ip", "whois", "查询" -> require(sender, "ipcheck.query", () -> handleIp(sender, args));
            case "check", "检查" -> require(sender, "ipcheck.query", () -> handleCheck(sender, args));
            case "scan", "扫描" -> require(sender, "ipcheck.scan", () -> handleScan(sender));
            case "findings", "结果" -> require(sender, "ipcheck.scan", () -> handleFindings(sender, args));
            case "attempts", "记录" -> require(sender, "ipcheck.audit", () -> handleAttempts(sender, args));
            case "rules", "名单" -> require(sender, "ipcheck.rules", () -> handleRules(sender, args));
            case "block", "deny", "封禁" ->
                    require(sender, "ipcheck.rules", () -> handleAddRule(sender, args, RuleType.BLACKLIST));
            case "unblock", "解封" ->
                    require(sender, "ipcheck.rules", () -> handleRemoveRule(sender, args, RuleType.BLACKLIST));
            case "allow", "ipallow", "IP白名单" ->
                    require(sender, "ipcheck.rules", () -> handleAddRule(sender, args, RuleType.WHITELIST));
            case "unallow", "ipunallow", "取消IP白名单" ->
                    require(sender, "ipcheck.rules", () -> handleRemoveRule(sender, args, RuleType.WHITELIST));
            case "bypass", "whitelist", "白名单" ->
                    require(sender, "ipcheck.whitelist", () -> handleWhitelist(sender, args));
            case "audit", "审计" -> require(sender, "ipcheck.audit", () -> handleAudit(sender, args));
            case "geo", "归属地" -> require(sender, "ipcheck.geo", () -> handleGeo(sender, args));
            case "reload", "重载" -> require(sender, "ipcheck.admin.reload", () -> handleReload(sender));
            case "status", "状态" -> require(sender, "ipcheck.admin", () -> handleStatus(sender));
            case "purge", "注销" -> require(sender, "ipcheck.admin", () -> handlePurge(sender, args));
            default -> require(sender, "ipcheck.query", () -> handlePlayer(sender, args[0]));
        }
    }

    private void require(CommandSender sender, String permission, Runnable action) {
        if (!sender.hasPermission(permission)) {
            msg(sender, "no-permission", Map.of());
            return;
        }
        action.run();
    }

    private void handlePlayer(CommandSender sender, String name) {
        String currentIp = currentIpOf(name);
        async(sender, () -> {
            AuthMeBridge authMe = plugin.authMe();
            if (authMe == null || !authMe.available()) {
                msg(sender, "authme-unavailable", Map.of());
                return;
            }
            Optional<AuthProfile> stored = authMe.profile(name);
            if (stored.isEmpty()) {
                msg(sender, "player-not-found", Map.of("player", name));
                return;
            }
            AuthProfile profile = stored.get();
            msg(sender, "info-header", Map.of("player", profile.name()));
            msg(sender, "info-uuid", Map.of("uuid",
                    profile.uuid().map(Object::toString).orElse(messages().get("info-unknown"))));
            msg(sender, "info-registered", Map.of("time", time(profile.registeredAt())));
            msg(sender, "info-registration-ip", Map.of("ip",
                    profile.registrationIp().orElse(messages().get("info-unknown"))));
            msg(sender, "info-last-login", Map.of(
                    "time", profile.lastLoginAt().map(IpCheckCommand::time).orElse("-"),
                    "ip", profile.lastLoginIp().orElse("-")));
            if (currentIp != null) {
                msg(sender, "info-current-ip", Map.of("ip", currentIp));
            }
            profile.registrationIp().ifPresent(ip -> plugin.geoService().cached(ip).join()
                    .ifPresent(info -> msg(sender, "info-geo", geoPlaceholders(info))));
            plugin.audit(sender, "查看玩家", profile.name(), profile.registrationIp().orElse("-"));
        });
    }

    private void handleAlts(CommandSender sender, String[] args) {
        if (args.length < 2) {
            plain(sender, "help-alts");
            return;
        }
        String name = args[1];
        String currentIp = currentIpOf(name);
        async(sender, () -> {
            List<AltMatch> matches = plugin.altsNow(name, currentIp);
            msg(sender, "alts-header", Map.of("player", name));
            if (matches.isEmpty()) {
                msg(sender, "alts-empty", Map.of());
            }
            for (AltMatch match : matches) {
                msg(sender, "alts-line", Map.of("player", match.name(), "ip", match.ip()));
            }
            plugin.audit(sender, "查询小号", name, "count=" + matches.size());
        });
    }

    private void handleIp(CommandSender sender, String[] args) {
        if (args.length < 2) {
            plain(sender, "help-ip");
            return;
        }
        String ip;
        try {
            ip = IpUtil.normalize(args[1]);
        } catch (IllegalArgumentException exception) {
            msg(sender, "rule-invalid-cidr", Map.of("value", args[1]));
            return;
        }
        async(sender, () -> {
            AuthMeBridge authMe = plugin.authMe();
            if (authMe == null || !authMe.available()) {
                msg(sender, "authme-unavailable", Map.of());
                return;
            }
            List<String> names = authMe.namesByIp(ip);
            msg(sender, "ip-header", Map.of("ip", ip));
            if (names.isEmpty()) {
                msg(sender, "ip-empty", Map.of());
            }
            for (String name : names) {
                msg(sender, "ip-line", Map.of("player", name));
            }
            plugin.audit(sender, "查询IP", ip, "count=" + names.size());
        });
    }

    private void handleScan(CommandSender sender) {
        Optional<CompletableFuture<IpCheckPlugin.ScanResult>> started = plugin.startScan();
        if (started.isEmpty()) {
            msg(sender, "scan-running", Map.of());
            return;
        }
        msg(sender, "scan-started", Map.of());
        // Progress interval scales with the account count so big scans do not flood the console.
        java.util.concurrent.atomic.AtomicReference<BukkitTask> ticker =
                new java.util.concurrent.atomic.AtomicReference<>();
        Runnable[] schedule = new Runnable[1];
        schedule[0] = () -> ticker.set(Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (started.get().isDone()) {
                return;
            }
            String plain = "扫描进度：" + plugin.scanDone() + "/" + plugin.scanTotal()
                    + " 个账号，命中 " + plugin.scanHits() + " 条，已用时 "
                    + ((System.currentTimeMillis() - plugin.scanStartedAt()) / 1000L) + " 秒";
            plugin.getLogger().info(plain);
            // Console already got the line above; only players need the chat copy.
            if (!(sender instanceof org.bukkit.command.ConsoleCommandSender)) {
                Chat.send(plugin, sender, "§7" + plain);
            }
            schedule[0].run();
        }, scanProgressTicks(plugin.scanTotal())));
        schedule[0].run();
        started.get().whenComplete((result, error) -> {
            BukkitTask task = ticker.get();
            if (task != null) {
                task.cancel();
            }
            if (error != null) {
                plugin.getLogger().log(Level.WARNING, "AuthMe 扫描失败", error);
                msg(sender, "database-error", Map.of("reason", String.valueOf(error.getMessage())));
                return;
            }
            msg(sender, "scan-done", Map.of(
                    "accounts", String.valueOf(result.accounts()),
                    "ips", String.valueOf(result.addresses()),
                    "findings", String.valueOf(result.findings()),
                    "seconds", String.format(Locale.ROOT, "%.1f", result.millis() / 1000.0)));
            plugin.audit(sender, "扫描AuthMe", "-", "findings=" + result.findings());
        });
    }

    /**
     * Progress report interval in ticks, by total account count:
     * under 2000 → 10s, under 5000 → 15s, the rest (including 10000+) → 30s.
     */
    public static long scanProgressTicks(int accounts) {
        if (accounts < 1000) {
            return 200L;
        }
        if (accounts < 5000) {
            return 600L;
        }
        if (accounts < 10000) {
            return 1200L;
        }
        if (accounts < 15000) {
            return 1800L;
        }
        if (accounts < 20000) {
            return 2400L;
        }
        return 6000L;
    }

    private void handleFindings(CommandSender sender, String[] args) {
        async(sender, () -> {
            int total = plugin.findingStore().count().join();
            int pages = Math.max(1, (total + PAGE_SIZE - 1) / PAGE_SIZE);
            int page = Math.max(parsePage(args, 1), 1);
            if (page > pages) {
                msg(sender, "page-out-of-range", Map.of("pages", String.valueOf(pages)));
                return;
            }
            List<FindingStore.Finding> findings = plugin.findingStore()
                    .page((page - 1) * PAGE_SIZE, PAGE_SIZE).join();
            msg(sender, "findings-header", Map.of(
                    "total", String.valueOf(total),
                    "page", String.valueOf(page),
                    "pages", String.valueOf(pages)));
            if (findings.isEmpty()) {
                msg(sender, "findings-empty", Map.of());
                return;
            }
            List<String> lines = new ArrayList<>();
            for (FindingStore.Finding finding : findings) {
                boolean registration = "register".equals(finding.source());
                lines.add(messages().prefixed("findings-line", Map.of(
                        "player", finding.name(),
                        "ip", finding.ip(),
                        "source", messages().get(registration ? "findings-source-register"
                                : "findings-source-last"),
                        "kind", finding.kind(),
                        "detail", finding.detail())));
            }
            sendPageLines(sender, lines, page, pages, "/ipcheck findings");
        });
    }

    private void handleWhitelist(CommandSender sender, String[] args) {
        String action = args.length < 2 ? "list" : args[1].toLowerCase(Locale.ROOT);
        WhitelistFile whitelist = plugin.whitelist();
        if (whitelist == null) {
            msg(sender, "database-error", Map.of("reason", "白名单尚未加载"));
            return;
        }
        switch (action) {
            case "add", "添加", "增加" -> {
                if (args.length < 3) {
                    plain(sender, "help-whitelist");
                    return;
                }
                String target = args[2];
                Player online = Bukkit.getPlayerExact(target);
                String value = online != null ? online.getUniqueId().toString() : target;
                String label = online != null ? online.getName() : (looksLikeUuid(target) ? null : target);
                async(sender, () -> {
                    try {
                        boolean added = whitelist.add(value, label);
                        whitelist.save();
                        plugin.refreshBypassList();
                        String shown = label == null ? value : label;
                        msg(sender, added ? "whitelist-added" : "whitelist-exists", Map.of("player", shown));
                        plugin.audit(sender, "白名单添加", value, shown);
                    } catch (java.io.IOException exception) {
                        msg(sender, "database-error", Map.of("reason", "白名单文件写入失败"));
                        plugin.getLogger().log(Level.WARNING, "白名单文件写入失败", exception);
                    }
                });
            }
            case "remove", "移除", "删除" -> {
                if (args.length < 3) {
                    plain(sender, "help-whitelist");
                    return;
                }
                String target = args[2];
                async(sender, () -> {
                    try {
                        boolean removed = whitelist.remove(target);
                        if (removed) {
                            whitelist.save();
                            plugin.refreshBypassList();
                            msg(sender, "whitelist-removed", Map.of("player", target));
                            plugin.audit(sender, "白名单移除", target, "");
                        } else {
                            msg(sender, "whitelist-not-found", Map.of("player", target));
                        }
                    } catch (java.io.IOException exception) {
                        msg(sender, "database-error", Map.of("reason", "白名单文件写入失败"));
                        plugin.getLogger().log(Level.WARNING, "白名单文件写入失败", exception);
                    }
                });
            }
            default -> {
                List<WhitelistFile.Entry> entries = whitelist.entries();
                msg(sender, "whitelist-list-header", Map.of("total", String.valueOf(entries.size())));
                if (entries.isEmpty()) {
                    msg(sender, "whitelist-list-empty", Map.of());
                    return;
                }
                List<String> lines = new ArrayList<>();
                for (WhitelistFile.Entry entry : entries) {
                    String shown = entry.label() == null || entry.label().isBlank()
                            ? entry.value()
                            : entry.label() + " &8(" + entry.value() + "&8)";
                    lines.add(messages().prefixed("whitelist-list-line", Map.of("player", shown)));
                }
                sendPage(sender, lines, parsePage(args, 2), "/ipcheck whitelist list");
            }
        }
    }

    private static boolean looksLikeUuid(String value) {
        return value.matches("(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$");
    }

    private void handleAttempts(CommandSender sender, String[] args) {
        async(sender, () -> {
            int total = plugin.loginAttemptStore().count().join();
            int pages = Math.max(1, (total + PAGE_SIZE - 1) / PAGE_SIZE);
            int page = Math.max(parsePage(args, 1), 1);
            if (page > pages) {
                msg(sender, "page-out-of-range", Map.of("pages", String.valueOf(pages)));
                return;
            }
            List<LoginAttemptStore.Attempt> attempts = plugin.loginAttemptStore()
                    .page((page - 1) * PAGE_SIZE, PAGE_SIZE).join();
            msg(sender, "attempts-header", Map.of("total", String.valueOf(total)));
            if (attempts.isEmpty()) {
                msg(sender, "attempts-empty", Map.of());
                return;
            }
            List<String> lines = new ArrayList<>();
            for (LoginAttemptStore.Attempt attempt : attempts) {
                String source = switch (attempt.source()) {
                    case "register" -> messages().get("attempts-source-register");
                    default -> messages().get("attempts-source-current");
                };
                lines.add(messages().prefixed("attempts-line", Map.of(
                        "time", time(attempt.at()),
                        "player", attempt.name(),
                        "ip", attempt.ip(),
                        "source", source,
                        "kind", attempt.kind(),
                        "detail", attempt.detail(),
                        "bypass", attempt.bypassed() ? messages().get("attempts-bypassed") : "")));
            }
            sendPageLines(sender, lines, page, pages, "/ipcheck attempts");
        });
    }

    private void handleRules(CommandSender sender, String[] args) {
        async(sender, () -> {
            List<RuleEntry> rules = plugin.ruleStore().list().join();
            long blacklist = rules.stream().filter(rule -> rule.type() == RuleType.BLACKLIST).count();
            long whitelist = rules.size() - blacklist;
            msg(sender, "rules-header", Map.of(
                    "blacklist", String.valueOf(blacklist),
                    "whitelist", String.valueOf(whitelist)));
            if (rules.isEmpty()) {
                msg(sender, "rules-empty", Map.of());
                return;
            }
            List<String> lines = new ArrayList<>();
            for (RuleEntry rule : rules) {
                lines.add(messages().prefixed("rules-line", Map.of(
                        "cidr", rule.cidr(),
                        "type", messages().get(rule.type().messageKey()),
                        "reason", rule.reason().isBlank() ? "-" : rule.reason(),
                        "expires", rule.permanent() ? messages().get("expires-permanent") : time(rule.expiresAt()),
                        "created_by", rule.createdBy().isBlank() ? "-" : rule.createdBy())));
            }
            sendPage(sender, lines, parsePage(args, 1), "/ipcheck rules");
        });
    }

    private void handleCheck(CommandSender sender, String[] args) {
        if (args.length < 2) {
            plain(sender, "help-check");
            return;
        }
        String ip;
        try {
            ip = IpUtil.normalize(args[1]);
        } catch (IllegalArgumentException exception) {
            msg(sender, "rule-invalid-cidr", Map.of("value", args[1]));
            return;
        }
        async(sender, () -> {
            InetAddress address = IpUtil.parse(ip);
            msg(sender, "check-header", Map.of("ip", ip));
            DatacenterDatabase database = plugin.datacenterDatabase();
            Optional<String> provider = database == null ? Optional.empty() : database.providerOf(address);
            if (provider.isEmpty()) {
                msg(sender, "check-provider-none", Map.of());
            } else {
                boolean blocked = plugin.datacenterGuard().blockedProvider(address).isPresent();
                msg(sender, "check-provider", Map.of(
                        "provider", DisplayNames.of(provider.get()),
                        "state", messages().get(blocked ? "check-state-blocked" : "check-state-allowed")));
                List<Integer> asns = AsnCatalog.asnsOf(provider.get());
                if (!asns.isEmpty()) {
                    msg(sender, "check-asns", Map.of("asns", asns.stream()
                            .map(asn -> asn + AsnCatalog.ownerOf(asn)
                                    .map(owner -> " (" + owner + ")").orElse(""))
                            .collect(Collectors.joining(", "))));
                }
            }
            RulePolicy.Result rule = plugin.policy().evaluate(address, System.currentTimeMillis());
            if (rule.allowed()) {
                msg(sender, "check-rule-none", Map.of());
            } else {
                msg(sender, "check-rule", Map.of(
                        "cidr", rule.rule() == null ? "-" : rule.rule().cidr(),
                        "reason", rule.rule() == null || rule.rule().reason().isBlank()
                                ? "-" : rule.rule().reason()));
            }
            CountryDatabase countries = plugin.countryDatabase();
            Optional<String> country = countries == null ? Optional.empty() : countries.countryOf(address);
            boolean countryAllowed = plugin.countryGuard().blockedCountry(address).isEmpty();
            String countryState = messages().get(countryAllowed ? "check-country-allowed" : "check-country-blocked");
            msg(sender, country.isPresent() ? "check-country" : "check-country-unknown",
                    Map.of("country", country.orElse("未知"), "state", countryState));
            ReputationService reputation = plugin.reputationService();
            if (reputation == null || reputation.config().providers().isEmpty()) {
                msg(sender, "check-reputation-none", Map.of());
                plugin.audit(sender, "检查IP", ip, provider.orElse("none"));
                return;
            }
            probeReputation(sender, ip, reputation, provider.orElse("none"), country);
        });
    }

    /**
     * Fires every channel at once, reports progress to the console and the
     * sender every five seconds, and prints the full result set once the last
     * answer arrives.
     */
    private void probeReputation(CommandSender sender, String ip, ReputationService reputation,
                                 String providerLabel, Optional<String> localCountry) {
        ReputationProbe probe = reputation.probeAll(ip);
        msg(sender, "check-probe-started", Map.of("total", String.valueOf(probe.total())));
        if (probe.total() == 0) {
            plugin.audit(sender, "检查IP", ip, providerLabel);
            return;
        }
        BukkitTask[] ticker = new BukkitTask[1];
        ticker[0] = Bukkit.getScheduler().runTaskTimer(plugin, () -> {
            if (probe.finished()) {
                return;
            }
            String plain = "查询 " + ip + " 进度：" + probe.completed() + "/" + probe.total()
                    + "（已用时 " + (probe.elapsedMillis() / 1000L) + " 秒）";
            plugin.getLogger().info(plain);
            // Console already got the line above; only players need the chat copy.
            if (!(sender instanceof org.bukkit.command.ConsoleCommandSender)) {
                Chat.send(plugin, sender, "§7" + plain);
            }
        }, 100L, 100L);
        probe.result().whenComplete((outcomes, error) -> {
            if (ticker[0] != null) {
                ticker[0].cancel();
            }
            if (error != null) {
                plugin.getLogger().log(Level.WARNING, "并发查询代理检测失败", error);
                msg(sender, "database-error", Map.of("reason", String.valueOf(error.getMessage())));
                return;
            }
            showProbeOutcome(sender, ip, reputation, outcomes, localCountry);
            plugin.audit(sender, "检查IP", ip, providerLabel);
        });
    }

    private void showProbeOutcome(CommandSender sender, String ip, ReputationService reputation,
                                  List<ReputationProbe.Outcome> outcomes, Optional<String> localCountry) {
        List<ReputationResult> successes = new ArrayList<>();
        for (ReputationProbe.Outcome outcome : outcomes) {
            if (outcome.success()) {
                successes.add(outcome.result());
            }
        }
        msg(sender, "check-probe-done", Map.of(
                "ok", String.valueOf(successes.size()),
                "total", String.valueOf(outcomes.size())));
        for (ReputationProbe.Outcome outcome : outcomes) {
            if (!outcome.success()) {
                msg(sender, "check-reputation-failed", Map.of(
                        "provider", DisplayNames.of(outcome.provider()),
                        "error", outcome.error()));
                continue;
            }
            ReputationResult result = outcome.result();
            msg(sender, "check-reputation", Map.of(
                    "provider", DisplayNames.of(result.provider()),
                    "proxy", yesNo(result.proxy()),
                    "vpn", yesNo(result.vpn()),
                    "hosting", yesNo(result.hosting()),
                    "tor", yesNo(result.tor()),
                    "country", result.countryCode() == null || result.countryCode().isBlank()
                            ? "-" : result.countryCode().toUpperCase(Locale.ROOT),
                    "asn", result.asn() == null ? "-" : result.asn().toString(),
                    "detail", sentence(result.detail())));
        }
        // Country reported by the API channels, used as the location basis whenever
        // the bundled APNIC table has no record for this address.
        java.util.Map<String, List<String>> countries = reputation.countriesOf(ip);
        Optional<String> apiCountry = countries.isEmpty()
                ? Optional.empty() : Optional.of(countries.keySet().iterator().next());
        if (!countries.isEmpty()) {
            Map.Entry<String, List<String>> top = countries.entrySet().iterator().next();
            msg(sender, "check-country-api", Map.of(
                    "country", top.getKey(),
                    "providers", String.join("、", top.getValue())));
            msg(sender, localCountry.isEmpty() ? "check-country-api-used" : "check-country-api-reference",
                    Map.of());
        }

        Optional<ReputationPolicy.Verdict> verdict = reputation.policy().evaluate(successes);
        Optional<String> blockedCountry = blockedCountryOf(ip);
        if (verdict.isPresent()) {
            msg(sender, "check-reputation-blocked", Map.of(
                    "count", String.valueOf(verdict.get().confirmations()),
                    "min", String.valueOf(reputation.policy().minConfirmations()),
                    "provider", DisplayNames.of(verdict.get().provider()),
                    "reason", verdict.get().reason()));
        } else if (blockedCountry.isPresent()) {
            // No channel flagged it as proxy/hosting, but the location itself is not
            // allowed, so the login would still be blocked.
            msg(sender, "check-country-denied", Map.of(
                    "country", blockedCountry.get(),
                    "allowed", String.join("、", plugin.config().country().allowed())));
        } else {
            msg(sender, "check-reputation-allowed", Map.of(
                    "min", String.valueOf(reputation.policy().minConfirmations()),
                    "country", effectiveCountry(localCountry, apiCountry)));
        }
    }

    /** @return the country code that would block this address, if any */
    private Optional<String> blockedCountryOf(String ip) {
        try {
            return plugin.countryGuard().blockedCountry(IpUtil.parse(ip));
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    private static String effectiveCountry(Optional<String> localCountry, Optional<String> apiCountry) {
        Optional<String> effective = localCountry.isPresent() ? localCountry : apiCountry;
        return effective.orElse("-");
    }

    private void handleAddRule(CommandSender sender, String[] args, RuleType type) {
        if (args.length < 2) {
            plain(sender, type == RuleType.BLACKLIST ? "help-block" : "help-allow");
            return;
        }
        Cidr cidr;
        try {
            cidr = Cidr.parse(args[1]);
        } catch (IllegalArgumentException exception) {
            msg(sender, "rule-invalid-cidr", Map.of("value", args[1]));
            return;
        }
        long expiresAtMillis = 0L;
        int reasonStart = 2;
        if (type == RuleType.BLACKLIST && args.length > 2) {
            Optional<Long> duration = parseDuration(args[2]);
            if (duration.isPresent()) {
                long millis = duration.get();
                expiresAtMillis = millis <= 0L ? 0L : System.currentTimeMillis() + millis;
                reasonStart = 3;
            } else if (looksLikeDuration(args[2])) {
                msg(sender, "duration-invalid", Map.of());
                return;
            }
        }
        final long expiresAt = expiresAtMillis;
        String reason = reasonStart >= args.length
                ? ""
                : String.join(" ", Arrays.copyOfRange(args, reasonStart, args.length)).trim();
        String actor = actorName(sender);
        String normalized = cidr.text();
        async(sender, () -> {
            plugin.ruleStore().add(type, normalized, reason.isEmpty() ? "-" : reason, actor,
                    System.currentTimeMillis(), expiresAt).join();
            plugin.refreshPolicy();
            msg(sender, "rule-added", Map.of(
                    "cidr", normalized,
                    "type", messages().get(type.messageKey())));
            if (type == RuleType.BLACKLIST && !plugin.config().blacklistEnabled()) {
                msg(sender, "rules-blacklist-disabled", Map.of());
            }
            if (type == RuleType.WHITELIST && !plugin.config().whitelistEnabled()) {
                msg(sender, "rules-whitelist-disabled", Map.of());
            }
            plugin.audit(sender, "添加规则", normalized, type.name() + " " + reason);
        });
    }

    private void handleRemoveRule(CommandSender sender, String[] args, RuleType type) {
        if (args.length < 2) {
            plain(sender, type == RuleType.BLACKLIST ? "help-unblock" : "help-unallow");
            return;
        }
        Cidr cidr;
        try {
            cidr = Cidr.parse(args[1]);
        } catch (IllegalArgumentException exception) {
            msg(sender, "rule-invalid-cidr", Map.of("value", args[1]));
            return;
        }
        String normalized = cidr.text();
        async(sender, () -> {
            int removed = plugin.ruleStore().remove(type, normalized).join();
            plugin.refreshPolicy();
            if (removed <= 0) {
                msg(sender, "rule-not-found", Map.of("cidr", normalized));
                return;
            }
            msg(sender, "rule-removed", Map.of(
                    "cidr", normalized,
                    "type", messages().get(type.messageKey())));
            plugin.audit(sender, "移除规则", normalized, type.name());
        });
    }

    private void handleAudit(CommandSender sender, String[] args) {
        async(sender, () -> {
            int total = plugin.auditStore().count().join();
            int pages = Math.max(1, (total + PAGE_SIZE - 1) / PAGE_SIZE);
            int page = Math.max(parsePage(args, 1), 1);
            if (page > pages) {
                msg(sender, "page-out-of-range", Map.of("pages", String.valueOf(pages)));
                return;
            }
            List<AuditEntry> entries = plugin.auditStore().page((page - 1) * PAGE_SIZE, PAGE_SIZE).join();
            msg(sender, "audit-header", Map.of());
            if (entries.isEmpty()) {
                msg(sender, "audit-empty", Map.of());
                return;
            }
            List<String> lines = new ArrayList<>();
            for (AuditEntry entry : entries) {
                lines.add(messages().prefixed("audit-line", Map.of(
                        "time", time(entry.at()),
                        "actor", entry.actor(),
                        "action", entry.action(),
                        "target", entry.target(),
                        "detail", entry.detail())));
            }
            sendPageLines(sender, lines, page, pages, "/ipcheck audit");
        });
    }

    private void handleGeo(CommandSender sender, String[] args) {
        if (args.length < 2) {
            plain(sender, "help-geo");
            return;
        }
        if (!plugin.config().geo().enabled()) {
            msg(sender, "geo-disabled", Map.of());
            return;
        }
        String ip;
        try {
            ip = IpUtil.normalize(args[1]);
        } catch (IllegalArgumentException exception) {
            msg(sender, "rule-invalid-cidr", Map.of("value", args[1]));
            return;
        }
        async(sender, () -> {
            Optional<GeoInfo> info = plugin.geoService().lookup(ip, true).join();
            if (info.isEmpty()) {
                msg(sender, "geo-unavailable", Map.of());
            } else {
                msg(sender, "geo-header", Map.of("ip", ip));
                Map<String, String> placeholders = geoPlaceholders(info.get());
                msg(sender, "geo-line", placeholders);
                msg(sender, "geo-isp-line", placeholders);
                msg(sender, "geo-flags-line", placeholders);
            }
            plugin.audit(sender, "查询归属地", ip, info.isPresent() ? "ok" : "empty");
        });
    }

    private void handleReload(CommandSender sender) {
        // reloadAll() runs on the same pool, so joining it from a command task
        // could deadlock when several reloads overlap; react instead of waiting.
        plugin.reloadAll().whenComplete((ignored, error) -> {
            if (error != null) {
                plugin.getLogger().log(Level.WARNING, "重载失败", error);
                msg(sender, "database-error", Map.of("reason", String.valueOf(error.getMessage())));
                return;
            }
            msg(sender, "reload-done", Map.of());
            plugin.audit(sender, "重载配置", "-", "");
        });
    }

    /** Shows the local caches (range tables, proxy verdicts) and the scan status. */
    private void handleStatus(CommandSender sender) {
        async(sender, () -> {
            List<String> lines = new ArrayList<>();
            lines.add(messages().get("status-header"));
            DatacenterDatabase database = plugin.datacenterDatabase();
            lines.add(messages().format("status-builtin", Map.of(
                    "providers", String.valueOf(database == null ? 0 : database.providers().size()),
                    "ranges", String.valueOf(database == null ? 0 : database.rangeCount()))));
            CountryDatabase countries = plugin.countryDatabase();
            lines.add(messages().format("status-country", Map.of(
                    "countries", String.valueOf(countries == null ? 0 : countries.countries().size()),
                    "ranges", String.valueOf(countries == null ? 0 : countries.rangeCount()))));
            ReputationService reputation = plugin.reputationService();
            int stored = plugin.reputationStore() == null ? 0 : plugin.reputationStore().count().join();
            lines.add(messages().format("status-reputation", Map.of(
                    "ips", String.valueOf(reputation == null ? 0 : reputation.cachedIps()),
                    "entries", String.valueOf(reputation == null ? 0 : reputation.cachedEntries()),
                    "stored", String.valueOf(stored),
                    "ttl", String.valueOf(reputation == null ? 0 : reputation.config().cacheSeconds()))));
            if (plugin.isScanRunning()) {
                lines.add(messages().format("status-scan-running", Map.of(
                        "done", String.valueOf(plugin.scanDone()),
                        "total", String.valueOf(plugin.scanTotal()),
                        "hits", String.valueOf(plugin.scanHits()),
                        "elapsed", String.valueOf(
                                Math.max(0L, (System.currentTimeMillis() - plugin.scanStartedAt()) / 1000L)))));
            } else if (plugin.lastScanResult() != null) {
                lines.add(messages().format("status-scan-last", Map.of(
                        "accounts", String.valueOf(plugin.lastScanResult().accounts()),
                        "findings", String.valueOf(plugin.lastScanResult().findings()),
                        "seconds", String.format(Locale.ROOT, "%.1f",
                                plugin.lastScanResult().millis() / 1000.0),
                        "time", time(plugin.lastScanFinishedAt()))));
            } else {
                lines.add(messages().get("status-scan-never"));
            }
            Chat.sendLines(plugin, sender, lines);
        });
    }

    /**
     * Deletes AuthMe registrations whose registration IP the last scan flagged as
     * a datacenter / hosting address. Dry-run by default; "confirm" performs it.
     */
    private void handlePurge(CommandSender sender, String[] args) {
        String category = "all";
        boolean confirm = false;
        for (int i = 1; i < args.length; i++) {
            String token = args[i].toLowerCase(Locale.ROOT);
            if (token.equals("confirm") || token.equals("确认")) {
                confirm = true;
                continue;
            }
            String mapped = purgeCategory(token);
            if (mapped == null) {
                msg(sender, "purge-usage", Map.of());
                return;
            }
            category = mapped;
        }
        final String selected = category;
        final boolean run = confirm;
        async(sender, () -> {
            List<FindingStore.Finding> findings = plugin.findingStore().page(0, 100_000).join();
            List<FindingStore.Finding> targets = new ArrayList<>();
            for (FindingStore.Finding finding : findings) {
                // Default scope: accounts whose *registration* IP violates the rules.
                if (!"register".equals(finding.source())) {
                    continue;
                }
                if (!"all".equals(selected) && !selected.equals(finding.kind())) {
                    continue;
                }
                targets.add(finding);
            }
            if (targets.isEmpty()) {
                msg(sender, "purge-empty", Map.of());
                return;
            }
            if (!run) {
                List<String> lines = new ArrayList<>();
                int shown = 0;
                for (FindingStore.Finding finding : targets) {
                    if (shown >= 20) {
                        break;
                    }
                    shown++;
                    lines.add(messages().prefixed("purge-line", Map.of(
                            "player", finding.name(), "ip", finding.ip(), "detail", finding.detail())));
                }
                Chat.sendLines(plugin, sender, lines);
                String label = messages().get("purge-category-" + selected.toLowerCase(Locale.ROOT));
                msg(sender, "purge-preview", Map.of("count", String.valueOf(targets.size()),
                        "category", label));
                return;
            }
            org.bukkit.scheduler.BukkitRunnable task = new org.bukkit.scheduler.BukkitRunnable() {
                private int index;
                private int done;
                private int failed;

                @Override
                public void run() {
                    if (index >= targets.size()) {
                        cancel();
                        msg(sender, "purge-done", Map.of(
                                "done", String.valueOf(done), "failed", String.valueOf(failed)));
                        plugin.audit(sender, "注销注册IP违规账号", selected,
                                "done=" + done + " failed=" + failed);
                        return;
                    }
                    FindingStore.Finding finding = targets.get(index++);
                    if (plugin.authMe().unregister(finding.name())) {
                        done++;
                    } else {
                        failed++;
                    }
                }
            };
            task.runTaskTimer(plugin, 0L, 1L);
        });
    }

    /** Maps a purge category keyword to the finding kind it selects ({@code all} = any). */
    public static String purgeCategory(String token) {
        return switch (token) {
            case "cloud", "datacenter", "idc", "云厂商", "机房" -> "DATACENTER";
            case "country", "geo", "国家", "属地", "地理位置" -> "COUNTRY";
            case "reputation", "proxy", "vpn", "tor", "代理" -> "REPUTATION";
            case "all", "所有", "全部" -> "all";
            default -> null;
        };
    }

    private void sendHelp(CommandSender sender) {
        Messages bundle = plugin.messages();
        if (bundle == null) {
            return;
        }
        List<String> lines = new ArrayList<>();
        for (String key : List.of("help-header", "help-query", "help-alts", "help-ip", "help-check",
                "help-scan", "help-findings", "help-attempts", "help-whitelist", "help-rules",
                "help-block", "help-unblock", "help-allow", "help-unallow", "help-audit",
                "help-geo", "help-reload", "help-status", "help-purge")) {
            lines.add(bundle.get(key));
        }
        Chat.sendLines(plugin, sender, lines);
    }

    /** Reads the live address of an online player; must run on a region thread. */
    private static String currentIpOf(String name) {
        Player online = Bukkit.getPlayerExact(name);
        if (online == null || online.getAddress() == null) {
            return null;
        }
        return IpUtil.normalize(online.getAddress().getAddress());
    }

    private void async(CommandSender sender, Runnable task) {
        plugin.submitAsync(() -> {
            try {
                task.run();
            } catch (Throwable throwable) {
                plugin.getLogger().log(Level.WARNING, "命令执行失败", throwable);
                msg(sender, "database-error", Map.of("reason", String.valueOf(throwable.getMessage())));
            }
        });
    }

    private void sendPage(CommandSender sender, List<String> lines, int page, String command) {
        int pages = Math.max(1, (lines.size() + PAGE_SIZE - 1) / PAGE_SIZE);
        int current = Math.max(page, 1);
        if (current > pages) {
            msg(sender, "page-out-of-range", Map.of("pages", String.valueOf(pages)));
            return;
        }
        int from = (current - 1) * PAGE_SIZE;
        int to = Math.min(from + PAGE_SIZE, lines.size());
        if (to > from) {
            Chat.sendLines(plugin, sender, lines.subList(from, to));
        }
        if (pages > 1 && current < pages) {
            Chat.send(plugin, sender, messages().prefixed("page-footer", Map.of(
                    "page", String.valueOf(current),
                    "pages", String.valueOf(pages),
                    "command", command,
                    "next", String.valueOf(current + 1))));
        }
    }

    /**
     * Pagination for handlers that already fetched a single database page. The
     * total page count comes from the caller, not from the lines of this page.
     */
    private void sendPageLines(CommandSender sender, List<String> lines, int page, int pages,
                               String command) {
        if (!lines.isEmpty()) {
            Chat.sendLines(plugin, sender, lines);
        }
        if (pages > 1 && page < pages) {
            Chat.send(plugin, sender, messages().prefixed("page-footer", Map.of(
                    "page", String.valueOf(page),
                    "pages", String.valueOf(pages),
                    "command", command,
                    "next", String.valueOf(page + 1))));
        }
    }

    private int parsePage(String[] args, int index) {
        if (args.length <= index) {
            return 1;
        }
        try {
            return Math.max(1, Integer.parseInt(args[index]));
        } catch (NumberFormatException exception) {
            return 1;
        }
    }

    private String actorName(CommandSender sender) {
        if (sender instanceof Player player) {
            return player.getName();
        }
        return plugin.config() == null ? "Console" : plugin.config().consoleName();
    }

    private static Optional<Long> parseDuration(String raw) {
        String value = raw.toLowerCase(Locale.ROOT);
        if (value.equals("perm") || value.equals("permanent") || value.equals("永久") || value.equals("-1")) {
            return Optional.of(0L);
        }
        long multiplier;
        switch (value.charAt(value.length() - 1)) {
            case 's' -> multiplier = 1_000L;
            case 'm' -> multiplier = 60_000L;
            case 'h' -> multiplier = 3_600_000L;
            case 'd' -> multiplier = 86_400_000L;
            case 'w' -> multiplier = 604_800_000L;
            default -> {
                return Optional.empty();
            }
        }
        try {
            long amount = Long.parseLong(value.substring(0, value.length() - 1));
            return amount <= 0L ? Optional.empty() : Optional.of(amount * multiplier);
        } catch (NumberFormatException exception) {
            return Optional.empty();
        }
    }

    private static boolean looksLikeDuration(String raw) {
        return raw.matches("(?i)^\\d+[a-z]{1,2}$");
    }

    private static Map<String, String> geoPlaceholders(GeoInfo info) {
        Map<String, String> placeholders = new HashMap<>();
        placeholders.put("country", info.country());
        placeholders.put("region", info.region());
        placeholders.put("city", info.city());
        placeholders.put("isp", info.isp());
        placeholders.put("asn", info.asn());
        placeholders.put("proxy", info.proxy() ? "是" : "否");
        placeholders.put("hosting", info.hosting() ? "是" : "否");
        return placeholders;
    }

    private static String yesNo(boolean value) {
        return value ? "是" : "否";
    }

    /** Capitalises a raw provider value such as {@code block=0} for display. */
    private static String sentence(String value) {
        if (value == null || value.isBlank()) {
            return "-";
        }
        String text = value.trim();
        return Character.toUpperCase(text.charAt(0)) + text.substring(1);
    }

    private static String time(long epochMillis) {
        return epochMillis <= 0L ? "-" : TIME_FORMAT.format(Instant.ofEpochMilli(epochMillis));
    }

    private static String time(Instant instant) {
        return instant == null ? "-" : TIME_FORMAT.format(instant);
    }

    private Messages messages() {
        return plugin.messages();
    }

    private void msg(CommandSender sender, String key, Map<String, ?> placeholders) {
        Messages bundle = plugin.messages();
        if (bundle == null) {
            return;
        }
        Chat.send(plugin, sender, bundle.prefixed(key, placeholders));
    }

    private void plain(CommandSender sender, String key) {
        Messages bundle = plugin.messages();
        if (bundle == null) {
            return;
        }
        Chat.send(plugin, sender, bundle.get(key));
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            List<String> candidates = new ArrayList<>(SUBCOMMANDS);
            candidates.addAll(onlineNames());
            return filter(candidates, args[0]);
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        if (args.length == 2 && (sub.equals("alts") || sub.equals("help"))) {
            return filter(onlineNames(), args[1]);
        }
        if (args.length == 2 && (sub.equals("whitelist") || sub.equals("bypass") || sub.equals("白名单"))) {
            return filter(List.of("add", "remove", "list"), args[1]);
        }
        if (args.length == 3 && (sub.equals("whitelist") || sub.equals("bypass") || sub.equals("白名单"))) {
            String action = args[1].toLowerCase(Locale.ROOT);
            if (action.equals("add") || action.equals("remove")) {
                return filter(onlineNames(), args[2]);
            }
        }
        if (args.length == 3 && sub.equals("block")) {
            return filter(List.of("perm", "1h", "1d", "7d"), args[2]);
        }
        return List.of();
    }

    private static List<String> onlineNames() {
        List<String> names = new ArrayList<>();
        for (Player player : Bukkit.getOnlinePlayers()) {
            names.add(player.getName());
        }
        return names;
    }

    private static List<String> filter(List<String> candidates, String prefix) {
        String lower = prefix.toLowerCase(Locale.ROOT);
        return candidates.stream()
                .filter(candidate -> candidate.toLowerCase(Locale.ROOT).startsWith(lower))
                .distinct()
                .toList();
    }
}
