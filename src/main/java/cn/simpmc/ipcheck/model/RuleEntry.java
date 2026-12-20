package cn.simpmc.ipcheck.model;

public record RuleEntry(long id, RuleType type, String cidr, String reason, String createdBy,
                        long createdAt, long expiresAt) {
    public boolean permanent() {
        return expiresAt <= 0L;
    }

    public boolean expired(long now) {
        return expiresAt > 0L && expiresAt <= now;
    }
}
