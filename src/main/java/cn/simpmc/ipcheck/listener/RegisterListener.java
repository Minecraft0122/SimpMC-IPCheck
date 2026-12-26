package cn.simpmc.ipcheck.listener;

import java.net.InetAddress;
import java.util.Optional;

import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;

import cn.simpmc.ipcheck.IpCheckPlugin;
import cn.simpmc.ipcheck.config.IpCheckConfig;
import cn.simpmc.ipcheck.reputation.ReputationService;
import cn.simpmc.ipcheck.rules.LoginCheck;
import cn.simpmc.ipcheck.scan.ScanMatcher;
import cn.simpmc.ipcheck.util.Chat;
import cn.simpmc.ipcheck.util.IpUtil;
import fr.xephi.authme.events.AuthMeAsyncPreRegisterEvent;

/**
 * Stops a non-compliant address from registering a new AuthMe account. Mirrors
 * the login checks (rules, builtin ranges, cached reputation, country) but only
 * applies to new registrations; existing accounts are left alone.
 */
public final class RegisterListener implements Listener {
    private final IpCheckPlugin plugin;

    public RegisterListener(IpCheckPlugin plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onPreRegister(AuthMeAsyncPreRegisterEvent event) {
        if (!event.canRegister()) {
            return;
        }
        IpCheckConfig config = plugin.config();
        if (config == null || !config.registration().blockNoncompliant()) {
            return;
        }
        Player player = event.getPlayer();
        InetAddress address = player.getAddress() == null ? null : player.getAddress().getAddress();
        if (address == null) {
            return;
        }
        LoginCheck.LoginGuards guards = new LoginCheck.LoginGuards(plugin.policy(),
                plugin.registrationDatacenterGuard(), plugin.registrationReputationGuard(),
                plugin.registrationCountryGuard());
        LoginCheck.Decision decision = LoginCheck.evaluate(guards, address, Optional.empty(), false,
                System.currentTimeMillis());
        if (decision.allowed()) {
            // Not yet verified: every enabled provider must have a fresh verdict.
            String normalized = IpUtil.normalize(address);
            ReputationService reputation = plugin.reputationService();
            boolean usesApi = plugin.registrationPolicy().active()
                    || config.enforcement().register().country();
            if (reputation != null && config.reputation().enabled()
                    && usesApi
                    && !reputation.config().providers().isEmpty()
                    && !reputation.hasCompleteCache(normalized)) {
                event.setCanRegister(false);
                reputation.warm(normalized);
                Chat.send(plugin, player, plugin.messages().get("register-pending"));
                plugin.getLogger().info("已暂缓注册 " + player.getName() + "（" + normalized
                        + "）：IP 检测尚未完成");
                return;
            }
            return;
        }
        event.setCanRegister(false);
        String reason = switch (decision.deny()) {
            case BLACKLIST -> "IP 已被封禁（" + ScanMatcher.describe(decision) + "）";
            case WHITELIST -> "IP 不在白名单内";
            case DATACENTER -> "机房 / VPS（" + ScanMatcher.describe(decision) + "）";
            case REPUTATION -> "代理 / VPN（" + ScanMatcher.describe(decision) + "）";
            case COUNTRY -> "属地 " + decision.provider() + " 不在允许范围";
            default -> "-";
        };
        String text = plugin.messages().format("register-denied", java.util.Map.of(
                "reason", reason, "ip", decision.blockedIp(),
                "contact", plugin.messages().get("contact")));
        Chat.send(plugin, player, text);
        plugin.getLogger().info("已阻止注册 " + player.getName() + "（" + decision.blockedIp()
                + "）：" + decision.deny() + " " + ScanMatcher.describe(decision));
        plugin.audit(null, "阻止注册", player.getName(),
                decision.deny() + " " + decision.blockedIp() + " " + ScanMatcher.describe(decision));
    }
}
