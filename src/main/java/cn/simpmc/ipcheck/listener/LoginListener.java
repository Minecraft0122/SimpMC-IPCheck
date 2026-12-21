package cn.simpmc.ipcheck.listener;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Level;

import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerLoginEvent;

import cn.simpmc.ipcheck.IpCheckPlugin;
import cn.simpmc.ipcheck.config.IpCheckConfig;
import cn.simpmc.ipcheck.rules.LoginCheck;
import cn.simpmc.ipcheck.scan.ScanMatcher;
import cn.simpmc.ipcheck.util.DisplayNames;
import cn.simpmc.ipcheck.util.IpUtil;

/** Enforces IP rules at login using AuthMe's registration IP as history. */
public final class LoginListener implements Listener {
    private final IpCheckPlugin plugin;

    public LoginListener(IpCheckPlugin plugin) {
        this.plugin = plugin;
    }

    /**
     * Warms the AuthMe registration-IP cache on the pre-login thread. The login
     * event itself runs on the global region thread, so hitting the AuthMe
     * database there would stall every other plugin's global tasks.
     */
    @EventHandler(priority = EventPriority.MONITOR)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        // Another plugin (e.g. an IP ban) already denied this connection: nothing
        // to warm up, the player will not reach the login event anyway.
        if (event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED) {
            return;
        }
        IpCheckConfig config = plugin.config();
        if (config == null || !config.checkRegistrationIp()) {
            return;
        }
        if (plugin.authMe() == null || !plugin.authMe().available()) {
            return;
        }
        plugin.authMe().registrationIp(event.getName());
    }

    /**
     * Runs after the ordinary login checks so a plugin that already banned this
     * address (banip and friends) keeps the decision; our rules only apply to
     * connections that are still allowed at this point.
     */
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onLogin(PlayerLoginEvent event) {
        Player player = event.getPlayer();
        InetAddress address = event.getAddress();
        IpCheckConfig config = plugin.config();
        if (address == null || config == null) {
            return;
        }
        if (event.getResult() != PlayerLoginEvent.Result.ALLOWED) {
            // Already denied by a higher-priority check (IP ban, whitelist, ...).
            return;
        }
        boolean bypassed = player.hasPermission("ipcheck.bypass")
                || plugin.bypassList().allows(player.getUniqueId(), player.getName());
        Optional<String> registrationIp = Optional.empty();
        if (config.checkRegistrationIp()) {
            // Cache-only: a miss is warmed in the background for the next login
            // instead of stalling the global region thread on an AuthMe query.
            long started = System.nanoTime();
            registrationIp = plugin.authMe().cachedRegistrationIp(player.getName());
            long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
            if (elapsedMs > 50L) {
                plugin.getLogger().warning("登录时读取注册 IP 缓存耗时 " + elapsedMs + "ms，请检查服务器负载。");
            }
            if (registrationIp.isEmpty()) {
                String name = player.getName();
                plugin.submitAsync(() -> plugin.authMe().registrationIp(name));
            }
        }
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(plugin.policy(), plugin.datacenterGuard(),
                plugin.reputationGuard(), plugin.countryGuard());
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address, registrationIp,
                config.checkRegistrationIp(), System.currentTimeMillis());
        if (decision.allowed()) {
            return;
        }

        // Every blocked attempt is recorded, including the ones the bypass list lets
        // through; the bypass is only an extra flag on the record.
        recordAttempt(player, decision, config, bypassed);
        plugin.audit(null, bypassed ? "白名单放行"
                        : (decision.historical() ? "注册IP拦截" : "登录拦截"), player.getName(),
                decision.deny() + " " + decision.blockedIp()
                        + (decision.provider() == null ? "" : " " + decision.provider()));
        if (bypassed) {
            plugin.getLogger().info("白名单放行 " + player.getName() + "（" + decision.blockedIp()
                    + "），规则本会拦截（" + decision.deny() + "）");
            return;
        }

        Map<String, String> placeholders = new HashMap<>();
        placeholders.put("ip", decision.blockedIp());
        placeholders.put("contact", plugin.messages().get("contact"));
        placeholders.put("rule", decision.rule() == null ? "-" : decision.rule().cidr());
        String messageKey;
        switch (decision.deny()) {
            case BLACKLIST -> {
                messageKey = decision.historical() ? "login-denied-history-blacklist" : "login-denied-blacklist";
                String reason = decision.rule() == null || decision.rule().reason().isBlank()
                        ? "-" : decision.rule().reason();
                placeholders.put("reason", reason);
            }
            case WHITELIST -> {
                messageKey = decision.historical()
                        ? "login-denied-history-whitelist" : "login-denied-whitelist";
                placeholders.put("reason", decision.rule() == null || decision.rule().reason().isBlank()
                        ? "-" : decision.rule().reason());
            }
            case DATACENTER -> {
                messageKey = decision.historical()
                        ? "login-denied-history-datacenter" : "login-denied-datacenter";
                placeholders.put("provider", DisplayNames.of(decision.provider()));
            }
            case REPUTATION -> {
                messageKey = decision.historical()
                        ? "login-denied-history-reputation" : "login-denied-reputation";
                placeholders.put("provider", DisplayNames.of(decision.provider()));
                placeholders.put("reason", decision.reason() == null ? "-" : decision.reason());
            }
            case COUNTRY -> {
                messageKey = decision.historical() ? "login-denied-history-country" : "login-denied-country";
                placeholders.put("country", decision.provider());
                placeholders.put("allowed", String.join("、", config.country().allowed()));
            }
            default -> messageKey = "login-denied-whitelist";
        }
        String template = plugin.messages().get(messageKey);
        String text = plugin.messages().format(messageKey, placeholders);
        if (!template.contains("%contact%")) {
            // Older messages.yml files predate the %contact% placeholder; still
            // tell the player how to appeal.
            text = text + "\n" + plugin.messages().get("contact");
        }
        event.disallow(PlayerLoginEvent.Result.KICK_BANNED, text);
        plugin.getLogger().info("已拦截 " + player.getName() + "（" + decision.blockedIp() + "），依据："
                + (decision.historical() ? "注册 IP" : "当前 IP") + "，类型：" + decision.deny()
                + (decision.provider() == null ? "" : "（" + decision.provider() + "）"));
    }

    private void recordAttempt(Player player, LoginCheck.Decision decision, IpCheckConfig config,
                               boolean bypassed) {
        if (!config.audit().recordAttempts() || plugin.loginAttemptStore() == null) {
            return;
        }
        plugin.loginAttemptStore().add(
                System.currentTimeMillis(),
                player.getUniqueId().toString(),
                player.getName(),
                decision.blockedIp(),
                decision.historical() ? "register" : "current",
                decision.deny().name(),
                ScanMatcher.describe(decision),
                bypassed);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        IpCheckConfig config = plugin.config();
        if (config == null) {
            return;
        }
        InetAddress address = player.getAddress() == null ? null : player.getAddress().getAddress();
        if (address == null) {
            return;
        }
        String ip = IpUtil.normalize(address);
        if (config.geo().enabled() && !IpUtil.isPrivate(address)) {
            plugin.geoService().lookup(ip, false);
        }
        if (config.reputation().enabled()) {
            plugin.checkJoinReputation(player, ip);
        }
        if (!config.alts().alertEnabled()) {
            return;
        }
        plugin.alts(player.getName(), ip)
                .thenAccept(matches -> {
                    if (matches.size() >= config.alts().alertThreshold()) {
                        plugin.notifyStaff(player, ip, matches);
                    }
                })
                .exceptionally(throwable -> {
                    plugin.getLogger().log(Level.WARNING,
                            "同 IP 账号检查失败：" + player.getName(), throwable);
                    return null;
                });
    }
}
