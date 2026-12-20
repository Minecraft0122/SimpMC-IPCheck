package cn.simpmc.ipcheck.storage;

import java.io.File;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * A single SQLite connection owned by one worker thread, so no statement ever
 * competes with another and no region thread performs disk I/O.
 */
public final class Database implements AutoCloseable {
    private static final int SCHEMA_VERSION = 5;

    @FunctionalInterface
    public interface SqlWork<T> {
        T run(Connection connection) throws SQLException;
    }

    @FunctionalInterface
    public interface SqlAction {
        void run(Connection connection) throws SQLException;
    }

    private final Connection connection;
    private final ExecutorService executor;

    private Database(Connection connection) {
        this.connection = connection;
        this.executor = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "IPCheck-SQLite");
            thread.setDaemon(true);
            return thread;
        });
    }

    public static Database open(File file) throws SQLException {
        File absolute = file.getAbsoluteFile();
        File parent = absolute.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new SQLException("cannot create database directory: " + parent);
        }
        Connection connection = DriverManager.getConnection("jdbc:sqlite:" + absolute.getPath());
        try (Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA journal_mode=WAL");
            statement.execute("PRAGMA foreign_keys=ON");
            statement.execute("PRAGMA busy_timeout=5000");
            statement.execute("PRAGMA synchronous=NORMAL");
        }
        migrate(connection);
        return new Database(connection);
    }

    private static void migrate(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            // Version 2 stopped recording IPs locally: AuthMe owns the player IP
            // history, so the duplicate tables of the first draft are removed.
            statement.execute("DROP TABLE IF EXISTS player_ips");
            statement.execute("DROP TABLE IF EXISTS players");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS rules (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        type TEXT NOT NULL,
                        cidr TEXT NOT NULL,
                        reason TEXT NOT NULL DEFAULT '',
                        created_by TEXT NOT NULL DEFAULT '',
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL DEFAULT 0,
                        UNIQUE (type, cidr)
                    )""");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        at INTEGER NOT NULL,
                        actor_uuid TEXT,
                        actor_name TEXT NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL DEFAULT '',
                        detail TEXT NOT NULL DEFAULT ''
                    )""");
            statement.execute("CREATE INDEX IF NOT EXISTS idx_audit_at ON audit (at)");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS geo_cache (
                        ip TEXT PRIMARY KEY,
                        payload TEXT NOT NULL,
                        fetched_at INTEGER NOT NULL
                    )""");
            // Version 5 stores the normalized verdicts only, so the raw JSON cache
            // of the first draft is dropped.
            statement.execute("DROP TABLE IF EXISTS reputation_cache");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS reputation_flags (
                        ip TEXT NOT NULL,
                        provider TEXT NOT NULL,
                        proxy INTEGER NOT NULL DEFAULT 0,
                        vpn INTEGER NOT NULL DEFAULT 0,
                        hosting INTEGER NOT NULL DEFAULT 0,
                        tor INTEGER NOT NULL DEFAULT 0,
                        public_proxy INTEGER NOT NULL DEFAULT 0,
                        known_bot INTEGER NOT NULL DEFAULT 0,
                        asn INTEGER,
                        organization TEXT,
                        country TEXT,
                        detail TEXT NOT NULL DEFAULT '',
                        fetched_at INTEGER NOT NULL,
                        PRIMARY KEY (ip, provider)
                    )""");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS scan_findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        uuid TEXT,
                        name TEXT NOT NULL,
                        ip TEXT NOT NULL,
                        source TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        detail TEXT NOT NULL DEFAULT '',
                        found_at INTEGER NOT NULL,
                        UNIQUE (name, ip, source)
                    )""");
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS login_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        at INTEGER NOT NULL,
                        uuid TEXT,
                        name TEXT NOT NULL,
                        ip TEXT NOT NULL,
                        source TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        detail TEXT NOT NULL DEFAULT '',
                        bypassed INTEGER NOT NULL DEFAULT 0
                    )""");
            statement.execute("CREATE INDEX IF NOT EXISTS idx_login_attempts_at ON login_attempts (at)");
            statement.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)");
            statement.execute("INSERT INTO schema_version (version) SELECT " + SCHEMA_VERSION
                    + " WHERE NOT EXISTS (SELECT 1 FROM schema_version)");
        }
    }

    public <T> CompletableFuture<T> supply(SqlWork<T> work) {
        CompletableFuture<T> future = new CompletableFuture<>();
        try {
            executor.execute(() -> {
                try {
                    future.complete(work.run(connection));
                } catch (Throwable throwable) {
                    future.completeExceptionally(throwable);
                }
            });
        } catch (RejectedExecutionException exception) {
            future.completeExceptionally(exception);
        }
        return future;
    }

    public CompletableFuture<Void> run(SqlAction work) {
        return supply(connection -> {
            work.run(connection);
            return null;
        });
    }

    @Override
    public void close() {
        try {
            executor.execute(() -> {
                try {
                    connection.close();
                } catch (SQLException ignored) {
                    // Closing is best effort during shutdown.
                }
            });
        } catch (RejectedExecutionException ignored) {
            return;
        }
        executor.shutdown();
        try {
            if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            executor.shutdownNow();
        }
    }
}
