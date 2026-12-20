package cn.simpmc.ipcheck.model;

import java.util.Locale;

public enum RuleType {
    BLACKLIST,
    WHITELIST;

    public static RuleType parse(String value) {
        return RuleType.valueOf(value.trim().toUpperCase(Locale.ROOT));
    }

    public String messageKey() {
        return this == BLACKLIST ? "type-blacklist" : "type-whitelist";
    }
}
