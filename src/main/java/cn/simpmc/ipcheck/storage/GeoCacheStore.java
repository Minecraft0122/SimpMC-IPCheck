package cn.simpmc.ipcheck.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import cn.simpmc.ipcheck.model.GeoCacheEntry;

public final class GeoCacheStore {
    private final Database database;

    public GeoCacheStore(Database database) {
        this.database = database;
    }

    public CompletableFuture<Optional<GeoCacheEntry>> get(String ip) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT ip, payload, fetched_at FROM geo_cache WHERE ip = ?")) {
                statement.setString(1, ip);
                try (ResultSet result = statement.executeQuery()) {
                    return result.next()
                            ? Optional.of(new GeoCacheEntry(result.getString(1), result.getString(2),
                                    result.getLong(3)))
                            : Optional.empty();
                }
            }
        });
    }

    public CompletableFuture<Void> put(String ip, String payload, long fetchedAt) {
        return database.run(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO geo_cache (ip, payload, fetched_at) VALUES (?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET payload = excluded.payload, fetched_at = excluded.fetched_at""")) {
                statement.setString(1, ip);
                statement.setString(2, payload);
                statement.setLong(3, fetchedAt);
                statement.executeUpdate();
            }
        });
    }

    public CompletableFuture<Integer> purgeBefore(long threshold) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM geo_cache WHERE fetched_at < ?")) {
                statement.setLong(1, threshold);
                return statement.executeUpdate();
            }
        });
    }
}
