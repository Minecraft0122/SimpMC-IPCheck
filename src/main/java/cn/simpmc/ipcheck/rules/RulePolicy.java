package cn.simpmc.ipcheck.rules;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.util.Cidr;

/**
 * Immutable snapshot of the configured IP rules. It is rebuilt whenever a rule
 * changes so login checks never touch the database or the plugin scheduler.
 */
public final class RulePolicy {
    public enum Deny {
        NONE,
        BLACKLIST,
        WHITELIST,
        DATACENTER,
        REPUTATION,
        COUNTRY
    }

    public record Result(boolean allowed, Deny deny, RuleEntry rule) {
        public static final Result ALLOWED = new Result(true, Deny.NONE, null);
    }

    private record Match(Cidr cidr, RuleEntry rule) {
    }

    private static final Comparator<Match> LONGEST_PREFIX_FIRST =
            Comparator.comparingInt((Match match) -> match.cidr().prefix()).reversed();

    private final List<Match> blacklist;
    private final List<Match> whitelist;
    private final boolean whitelistEnabled;
    private final boolean blacklistEnabled;

    private RulePolicy(List<Match> blacklist, List<Match> whitelist, boolean whitelistEnabled,
                       boolean blacklistEnabled) {
        this.blacklist = List.copyOf(blacklist);
        this.whitelist = List.copyOf(whitelist);
        this.whitelistEnabled = whitelistEnabled;
        this.blacklistEnabled = blacklistEnabled;
    }

    public static RulePolicy empty() {
        return new RulePolicy(List.of(), List.of(), false, true);
    }

    public static RulePolicy from(Collection<RuleEntry> rules, boolean whitelistEnabled) {
        return from(rules, whitelistEnabled, true);
    }

    public static RulePolicy from(Collection<RuleEntry> rules, boolean whitelistEnabled, boolean blacklistEnabled) {
        List<Match> blacklist = new ArrayList<>();
        List<Match> whitelist = new ArrayList<>();
        for (RuleEntry rule : rules) {
            Cidr cidr;
            try {
                cidr = Cidr.parse(rule.cidr());
            } catch (IllegalArgumentException exception) {
                continue;
            }
            Match match = new Match(cidr, rule);
            if (rule.type() == cn.simpmc.ipcheck.model.RuleType.BLACKLIST) {
                blacklist.add(match);
            } else {
                whitelist.add(match);
            }
        }
        blacklist.sort(LONGEST_PREFIX_FIRST);
        whitelist.sort(LONGEST_PREFIX_FIRST);
        return new RulePolicy(blacklist, whitelist, whitelistEnabled, blacklistEnabled);
    }

    public Result evaluate(InetAddress address, long now) {
        if (blacklistEnabled) {
            Match blocked = firstMatch(blacklist, address, now);
            if (blocked != null) {
                return new Result(false, Deny.BLACKLIST, blocked.rule());
            }
        }
        if (whitelistEnabled && firstMatch(whitelist, address, now) == null) {
            return new Result(false, Deny.WHITELIST, null);
        }
        return Result.ALLOWED;
    }

    private static Match firstMatch(List<Match> matches, InetAddress address, long now) {
        for (Match match : matches) {
            if (!match.rule().expired(now) && match.cidr().matches(address)) {
                return match;
            }
        }
        return null;
    }
}
