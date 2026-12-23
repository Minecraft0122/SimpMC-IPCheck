package cn.simpmc.ipcheck.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import cn.simpmc.ipcheck.reputation.ReputationResult;

/**
 * Durable cache of provider verdicts. Only the normalized signals are stored -
 * proxy/VPN/hosting/Tor/public proxy, ASN and origin - never the raw response,
 * which keeps the table small and the quota-saving behaviour stable.
 */
public final class ReputationStore {
    public record Entry(String ip, ReputationResult result, long fetchedAt) {
    }

    private final Database database;

    public ReputationStore(Database database) {
        this.database = database;
    }

    public CompletableFuture<List<Entry>> all() {
        return database.supply(connection -> {
            List<Entry> entries = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement("""
                    SELECT ip, provider, proxy, vpn, hosting, tor, public_proxy, known_bot, asn,
                           organization, country, detail, fetched_at
                    FROM reputation_flags""");
                 ResultSet result = statement.executeQuery()) {
                while (result.next()) {
                    String ip = result.getString(1);
                    int asnValue = result.getInt(9);
                    Integer asn = result.wasNull() ? null : asnValue;
                    ReputationResult verdict = new ReputationResult(
                            result.getString(2), ip,
                            result.getInt(3) != 0, result.getInt(4) != 0, result.getInt(5) != 0,
                            result.getInt(6) != 0, result.getInt(7) != 0, result.getInt(8) != 0,
                            asn, result.getString(10), result.getString(11), result.getString(12));
                    entries.add(new Entry(ip, verdict, result.getLong(13)));
                }
            }
            return entries;
        });
    }

    public CompletableFuture<Void> put(String ip, ReputationResult verdict, long fetchedAt) {
        return database.run(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO reputation_flags (ip, provider, proxy, vpn, hosting, tor, public_proxy,
                                                  known_bot, asn, organization, country, detail, fetched_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip, provider) DO UPDATE SET
                        proxy = excluded.proxy,
                        vpn = excluded.vpn,
                        hosting = excluded.hosting,
                        tor = excluded.tor,
                        public_proxy = excluded.public_proxy,
                        known_bot = excluded.known_bot,
                        asn = excluded.asn,
                        organization = excluded.organization,
                        country = excluded.country,
                        detail = excluded.detail,
                        fetched_at = excluded.fetched_at""")) {
                statement.setString(1, ip);
                statement.setString(2, verdict.provider());
                statement.setInt(3, verdict.proxy() ? 1 : 0);
                statement.setInt(4, verdict.vpn() ? 1 : 0);
                statement.setInt(5, verdict.hosting() ? 1 : 0);
                statement.setInt(6, verdict.tor() ? 1 : 0);
                statement.setInt(7, verdict.publicProxy() ? 1 : 0);
                statement.setInt(8, verdict.knownBot() ? 1 : 0);
                if (verdict.asn() == null) {
                    statement.setNull(9, java.sql.Types.INTEGER);
                } else {
                    statement.setInt(9, verdict.asn());
                }
                statement.setString(10, verdict.organization());
                statement.setString(11, verdict.countryCode());
                statement.setString(12, verdict.detail());
                statement.setLong(13, fetchedAt);
                statement.executeUpdate();
            }
        });
    }

    public CompletableFuture<Integer> purgeBefore(long threshold) {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM reputation_flags WHERE fetched_at < ?")) {
                statement.setLong(1, threshold);
                return statement.executeUpdate();
            }
        });
    }

    /** Number of cached provider verdict rows. */
    public CompletableFuture<Integer> count() {
        return database.supply(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT COUNT(*) FROM reputation_flags");
                 ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getInt(1) : 0;
            }
        });
    }
}
