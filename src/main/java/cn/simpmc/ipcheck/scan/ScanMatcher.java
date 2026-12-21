package cn.simpmc.ipcheck.scan;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

import cn.simpmc.ipcheck.rules.LoginCheck;
import cn.simpmc.ipcheck.util.DisplayNames;
import cn.simpmc.ipcheck.util.IpUtil;

/**
 * Checks the addresses AuthMe keeps for one account. Private addresses are
 * skipped because a LAN IP says nothing about abuse.
 */
public final class ScanMatcher {
    public static final String SOURCE_REGISTER = "register";
    public static final String SOURCE_LAST_LOGIN = "last-login";

    public record Hit(String ip, String source, String kind, String detail) {
    }

    private ScanMatcher() {
    }

    public static List<Hit> evaluate(LoginCheck.LoginGuards guards, String registrationIp, String lastLoginIp,
                                     long now) {
        List<Hit> hits = new ArrayList<>();
        add(hits, guards, registrationIp, SOURCE_REGISTER, now);
        if (lastLoginIp != null && !lastLoginIp.equals(registrationIp)) {
            add(hits, guards, lastLoginIp, SOURCE_LAST_LOGIN, now);
        }
        return hits;
    }

    private static void add(List<Hit> hits, LoginCheck.LoginGuards guards, String ip, String source, long now) {
        if (ip == null || ip.isBlank()) {
            return;
        }
        InetAddress address;
        try {
            address = IpUtil.parse(ip);
        } catch (IllegalArgumentException exception) {
            return;
        }
        if (IpUtil.isPrivate(address)) {
            return;
        }
        LoginCheck.Decision decision = LoginCheck.inspect(guards, address, now);
        if (decision.allowed()) {
            return;
        }
        hits.add(new Hit(IpUtil.normalize(address), source, decision.deny().name(), describe(decision)));
    }

    public static String describe(LoginCheck.Decision decision) {
        return switch (decision.deny()) {
            case BLACKLIST, WHITELIST -> {
                String cidr = decision.rule() == null ? "-" : decision.rule().cidr();
                String reason = decision.rule() == null || decision.rule().reason().isBlank()
                        ? "-" : decision.rule().reason();
                yield cidr + " (" + reason + ")";
            }
            case DATACENTER -> decision.provider() == null ? "-" : DisplayNames.of(decision.provider());
            case REPUTATION -> (decision.provider() == null ? "-" : DisplayNames.of(decision.provider()))
                    + (decision.reason() == null ? "" : " " + decision.reason());
            case COUNTRY -> decision.provider() == null ? "-" : decision.provider();
            default -> "-";
        };
    }
}
