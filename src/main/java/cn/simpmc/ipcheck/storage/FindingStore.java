package cn.simpmc.ipcheck.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/** Records of AuthMe accounts whose historical IP violates the current rules. */
public final class FindingStore {
    public record Finding(String uuid, String name, String ip, String source, String kind, String detail,
                          long foundAt) {
    }

    private final Database database;

    public FindingStore(Database database) {
        this.database = database;
    }

    /** Replaces the whole result set with one scan, atomically. */
    public CompletableFuture<Void> replaceAll(List<Finding> findings) {
        return database.run(connection -> {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM scan_findings")) {
                    clear.executeUpdate();
                }
                try (PreparedStatement insert = connection.prepareStatement("""
                        INSERT INTO scan_findings (uuid, name, ip, source, kind, detail, found_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)""")) {
                    for (Finding finding : findings) {
                        insert.setString(1, finding.uuid());
                        insert.setString(2, finding.name());
                        insert.setString(3, finding.ip());
                        insert.setString(4, finding.source());
                        insert.setString(5, finding.kind());
                        insert.setString(6, finding.detail());
                        insert.setLong(7, finding.foundAt());
                        insert.addBatch();
                    }
                    insert.executeBatch();
                }
                connection.commit();
            } catch (Exception exception) {
                try {
                    connection.rollback();
                } catch (Exception ignored) {
                    // The original failure is reported below.
                }
                throw exception;
            } finally {
                try {
                    connection.setAutoCommit(true);
                } catch (Exception ignored) {
                    // The connection is closed on shutdown.
                }
            }
        });
    }

    public CompletableFuture<Integer> count() {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT COUNT(*) FROM scan_findings");
                 ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getInt(1) : 0;
            }
        });
    }

    public CompletableFuture<List<Finding>> page(int offset, int limit) {
        return database.supply(connection -> {
            List<Finding> findings = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement("""
                    SELECT uuid, name, ip, source, kind, detail, found_at FROM scan_findings
                    ORDER BY found_at DESC, name, ip LIMIT ? OFFSET ?""")) {
                statement.setInt(1, limit);
                statement.setInt(2, offset);
                try (ResultSet result = statement.executeQuery()) {
                    while (result.next()) {
                        findings.add(new Finding(result.getString(1), result.getString(2), result.getString(3),
                                result.getString(4), result.getString(5), result.getString(6), result.getLong(7)));
                    }
                }
            }
            return findings;
        });
    }
}
