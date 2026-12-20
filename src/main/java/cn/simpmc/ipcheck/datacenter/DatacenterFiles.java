package cn.simpmc.ipcheck.datacenter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Reads and writes the refreshed CIDR snapshot kept in the plugin data folder. */
public final class DatacenterFiles {
    public static final String INDEX = "index.txt";
    public static final String META = "last-update.txt";

    public record Snapshot(Map<String, List<String>> ranges, long fetchedAt) {
    }

    private DatacenterFiles() {
    }

    public static Optional<Snapshot> read(Path directory) {
        Path index = directory.resolve(INDEX);
        if (!Files.isRegularFile(index)) {
            return Optional.empty();
        }
        List<String> names;
        try {
            names = Files.readAllLines(index, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            return Optional.empty();
        }
        Map<String, List<String>> ranges = new LinkedHashMap<>();
        for (String line : names) {
            String provider = line.replace("\uFEFF", "").trim();
            if (provider.isEmpty() || provider.startsWith("#")) {
                continue;
            }
            Path file = directory.resolve(provider + ".txt");
            if (!Files.isRegularFile(file)) {
                continue;
            }
            try {
                ranges.put(provider, Files.readAllLines(file, StandardCharsets.UTF_8));
            } catch (IOException ignored) {
                // A truncated provider file is skipped; the rest still load.
            }
        }
        if (ranges.isEmpty()) {
            return Optional.empty();
        }
        long fetchedAt = 0L;
        try {
            fetchedAt = Long.parseLong(Files.readString(directory.resolve(META), StandardCharsets.UTF_8).trim());
        } catch (IOException | NumberFormatException ignored) {
            // Missing metadata only means "unknown age".
        }
        return Optional.of(new Snapshot(ranges, fetchedAt));
    }

    public static void write(Path directory, Map<String, List<String>> ranges, long fetchedAt)
            throws IOException {
        Files.createDirectories(directory);
        for (Map.Entry<String, List<String>> entry : ranges.entrySet()) {
            Files.write(directory.resolve(entry.getKey() + ".txt"), entry.getValue(), StandardCharsets.UTF_8);
        }
        List<String> index = new ArrayList<>(ranges.keySet());
        Files.write(directory.resolve(INDEX), index, StandardCharsets.UTF_8);
        Files.writeString(directory.resolve(META), Long.toString(fetchedAt), StandardCharsets.UTF_8);
    }

    /** Last successful refresh in epoch milliseconds, or 0 when unknown. */
    public static long lastUpdate(Path directory) {
        try {
            return Long.parseLong(Files.readString(directory.resolve(META), StandardCharsets.UTF_8).trim());
        } catch (IOException | NumberFormatException exception) {
            return 0L;
        }
    }
}
