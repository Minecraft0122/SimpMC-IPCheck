package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import cn.simpmc.ipcheck.datacenter.DatacenterFiles;

class DatacenterFilesTest {
    @TempDir
    Path directory;

    @Test
    void roundTripsTheSnapshot() throws Exception {
        Map<String, List<String>> ranges = new LinkedHashMap<>();
        ranges.put("hetzner", List.of("5.9.0.0/16", "2001:db8::/32"));
        ranges.put("tor", List.of("2.29.201.23/32"));

        DatacenterFiles.write(directory, ranges, 1_700_000_000_000L);

        DatacenterFiles.Snapshot snapshot = DatacenterFiles.read(directory).orElseThrow();
        assertEquals(ranges, snapshot.ranges());
        assertEquals(1_700_000_000_000L, snapshot.fetchedAt());
        assertEquals(1_700_000_000_000L, DatacenterFiles.lastUpdate(directory));
    }

    @Test
    void missingSnapshotReadsEmpty() {
        assertTrue(DatacenterFiles.read(directory.resolve("absent")).isEmpty());
        assertEquals(0L, DatacenterFiles.lastUpdate(directory.resolve("absent")));
    }

    @Test
    void ignoresProviderFilesMissingFromTheIndex() throws Exception {
        DatacenterFiles.write(directory, Map.of("tor", List.of("2.29.201.23/32")), 1L);
        DatacenterFiles.write(directory.resolve("other"), Map.of("hetzner", List.of("5.9.0.0/16")), 2L);

        DatacenterFiles.Snapshot snapshot = DatacenterFiles.read(directory.resolve("other")).orElseThrow();
        assertEquals(List.of("hetzner"), List.copyOf(snapshot.ranges().keySet()));
    }
}
