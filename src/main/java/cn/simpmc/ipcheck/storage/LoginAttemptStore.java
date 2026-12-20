package cn.simpmc.ipcheck.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/** Every join request that a rule would have blocked, including bypassed ones. */
public final class LoginAttemptStore {
    public record Attempt(long at, String uuid, String name, String ip, String source, String kind,
                          String detail, boolean bypassed) {
    }

    private final Database database;

    public LoginAttemptStore(Database database) {
        this.database = database;
    }

    public CompletableFuture<Void> add(long at, String uuid, String name, String ip, String source,
                                       String kind, String detail, boolean bypassed) {
        return database.run(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO login_attempts (at, uuid, name, ip, source, kind, detail, bypassed)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""")) {
                statement.setLong(1, at);
                statement.setString(2, uuid);
                statement.setString(3, name);
                statement.setString(4, ip);
                statement.setString(5, source);
                statement.setString(6, kind);
                statement.setString(7, detail);
                statement.setInt(8, bypassed ? 1 : 0);
                statement.executeUpdate();
            }
        });
    }

    public CompletableFuture<Integer> count() {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT COUNT(*) FROM login_attempts");
                 ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getInt(1) : 0;
            }
        });
    }

    public CompletableFuture<List<Attempt>> page(int offset, int limit) {
        return database.supply(connection -> {
            List<Attempt> attempts = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement("""
                    SELECT at, uuid, name, ip, source, kind, detail, bypassed FROM login_attempts
                    ORDER BY at DESC, id DESC LIMIT ? OFFSET ?""")) {
                statement.setInt(1, limit);
                statement.setInt(2, offset);
                try (ResultSet result = statement.executeQuery()) {
                    while (result.next()) {
                        attempts.add(new Attempt(result.getLong(1), result.getString(2), result.getString(3),
                                result.getString(4), result.getString(5), result.getString(6),
                                result.getString(7), result.getInt(8) != 0));
                    }
                }
            }
            return attempts;
        });
    }

    public CompletableFuture<Integer> purgeBefore(long threshold) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM login_attempts WHERE at < ?")) {
                statement.setLong(1, threshold);
                return statement.executeUpdate();
            }
        });
    }
}
