package cn.simpmc.ipcheck.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import cn.simpmc.ipcheck.model.AuditEntry;

public final class AuditStore {
    private final Database database;

    public AuditStore(Database database) {
        this.database = database;
    }

    public CompletableFuture<Void> add(long at, String actorUuid, String actorName, String action,
                                       String target, String detail) {
        return database.run(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO audit (at, actor_uuid, actor_name, action, target, detail)
                    VALUES (?, ?, ?, ?, ?, ?)""")) {
                statement.setLong(1, at);
                statement.setString(2, actorUuid);
                statement.setString(3, actorName);
                statement.setString(4, action);
                statement.setString(5, target);
                statement.setString(6, detail);
                statement.executeUpdate();
            }
        });
    }

    public CompletableFuture<List<AuditEntry>> page(int offset, int limit) {
        return database.supply(connection -> {
            List<AuditEntry> entries = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement("""
                    SELECT at, actor_name, action, target, detail FROM audit
                    ORDER BY at DESC, id DESC LIMIT ? OFFSET ?""")) {
                statement.setInt(1, limit);
                statement.setInt(2, offset);
                try (ResultSet result = statement.executeQuery()) {
                    while (result.next()) {
                        entries.add(new AuditEntry(result.getLong(1), result.getString(2), result.getString(3),
                                result.getString(4), result.getString(5)));
                    }
                }
            }
            return entries;
        });
    }

    public CompletableFuture<Integer> count() {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT COUNT(*) FROM audit");
                 ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getInt(1) : 0;
            }
        });
    }

    public CompletableFuture<Integer> purgeBefore(long threshold) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("DELETE FROM audit WHERE at < ?")) {
                statement.setLong(1, threshold);
                return statement.executeUpdate();
            }
        });
    }
}
