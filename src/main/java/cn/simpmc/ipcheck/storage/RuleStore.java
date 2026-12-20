package cn.simpmc.ipcheck.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import cn.simpmc.ipcheck.model.RuleEntry;
import cn.simpmc.ipcheck.model.RuleType;

public final class RuleStore {
    private final Database database;

    public RuleStore(Database database) {
        this.database = database;
    }

    public CompletableFuture<List<RuleEntry>> list() {
        return database.supply(connection -> {
            List<RuleEntry> rules = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement("""
                    SELECT id, type, cidr, reason, created_by, created_at, expires_at
                    FROM rules ORDER BY type, created_at DESC""")) {
                try (ResultSet result = statement.executeQuery()) {
                    while (result.next()) {
                        rules.add(read(result));
                    }
                }
            }
            return rules;
        });
    }

    public CompletableFuture<Optional<RuleEntry>> find(RuleType type, String cidr) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("""
                    SELECT id, type, cidr, reason, created_by, created_at, expires_at
                    FROM rules WHERE type = ? AND cidr = ?""")) {
                statement.setString(1, type.name());
                statement.setString(2, cidr);
                try (ResultSet result = statement.executeQuery()) {
                    return result.next() ? Optional.of(read(result)) : Optional.empty();
                }
            }
        });
    }

    public CompletableFuture<Void> add(RuleType type, String cidr, String reason, String createdBy,
                                       long createdAt, long expiresAt) {
        return database.run(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO rules (type, cidr, reason, created_by, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(type, cidr) DO UPDATE SET
                        reason = excluded.reason,
                        created_by = excluded.created_by,
                        created_at = excluded.created_at,
                        expires_at = excluded.expires_at""")) {
                statement.setString(1, type.name());
                statement.setString(2, cidr);
                statement.setString(3, reason);
                statement.setString(4, createdBy);
                statement.setLong(5, createdAt);
                statement.setLong(6, expiresAt);
                statement.executeUpdate();
            }
        });
    }

    public CompletableFuture<Integer> remove(RuleType type, String cidr) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM rules WHERE type = ? AND cidr = ?")) {
                statement.setString(1, type.name());
                statement.setString(2, cidr);
                return statement.executeUpdate();
            }
        });
    }

    public CompletableFuture<Integer> purgeExpired(long now) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM rules WHERE expires_at > 0 AND expires_at <= ?")) {
                statement.setLong(1, now);
                return statement.executeUpdate();
            }
        });
    }

    private static RuleEntry read(ResultSet result) throws java.sql.SQLException {
        return new RuleEntry(result.getLong(1), RuleType.parse(result.getString(2)), result.getString(3),
                result.getString(4), result.getString(5), result.getLong(6), result.getLong(7));
    }
}
