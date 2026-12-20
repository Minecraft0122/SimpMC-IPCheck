package cn.simpmc.ipcheck.rules;

import java.net.InetAddress;
import java.util.Optional;

import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.util.IpUtil;

/**
 * Decides whether a login may proceed. Every check runs twice: once against the
 * live address and once against the address the account was registered with, so
 * an account whose first login was not compliant stays blocked.
 */
public final class LoginCheck {
    public record LoginGuards(RulePolicy policy, DatacenterGuard datacenter, ReputationGuard reputation,
                              CountryGuard country) {
        public static LoginGuards of(RulePolicy policy) {
            return new LoginGuards(policy, DatacenterGuard.none(), ReputationGuard.none(), CountryGuard.none());
        }
    }

    public record Decision(boolean allowed, RulePolicy.Deny deny, String blockedIp, RuleEntry rule,
                           String provider, String reason, boolean historical) {
        public static final Decision ALLOWED =
                new Decision(true, RulePolicy.Deny.NONE, null, null, null, null, false);
    }

    private LoginCheck() {
    }

    public static Decision evaluate(LoginGuards guards, InetAddress currentAddress,
                                    Optional<String> registrationIp, boolean checkRegistrationIp, long now) {
        String currentIp = IpUtil.normalize(currentAddress);
        Decision current = inspect(guards, currentAddress, currentIp, now);
        if (!current.allowed()) {
            return current;
        }
        if (!checkRegistrationIp) {
            return Decision.ALLOWED;
        }
        String registered = registrationIp.map(String::trim).orElse("");
        if (registered.isEmpty() || registered.equals(currentIp)) {
            return Decision.ALLOWED;
        }
        InetAddress registeredAddress;
        try {
            registeredAddress = IpUtil.parse(registered);
        } catch (IllegalArgumentException exception) {
            return Decision.ALLOWED;
        }
        Decision historical = inspect(guards, registeredAddress, registered, now);
        return historical.allowed() ? Decision.ALLOWED
                : new Decision(false, historical.deny(), historical.blockedIp(), historical.rule(),
                        historical.provider(), historical.reason(), true);
    }

    /** Evaluates one address against every guard; used by the login path and the scan. */
    public static Decision inspect(LoginGuards guards, InetAddress address, long now) {
        return inspect(guards, address, IpUtil.normalize(address), now);
    }

    private static Decision inspect(LoginGuards guards, InetAddress address, String ip, long now) {
        RulePolicy.Result rule = guards.policy().evaluate(address, now);
        if (!rule.allowed()) {
            return new Decision(false, rule.deny(), ip, rule.rule(), null, null, false);
        }
        Optional<String> datacenter = guards.datacenter().blockedProvider(address);
        if (datacenter.isPresent()) {
            return new Decision(false, RulePolicy.Deny.DATACENTER, ip, null, datacenter.get(), null, false);
        }
        Optional<ReputationGuard.ReputationVerdict> reputation = guards.reputation().deny(address);
        if (reputation.isPresent()) {
            return new Decision(false, RulePolicy.Deny.REPUTATION, ip, null,
                    reputation.get().provider(), reputation.get().reason(), false);
        }
        Optional<String> country = guards.country().blockedCountry(address);
        if (country.isPresent()) {
            return new Decision(false, RulePolicy.Deny.COUNTRY, ip, null, country.get(), null, false);
        }
        return Decision.ALLOWED;
    }
}
