package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import cn.simpmc.ipcheck.config.ConfigMigrator;

class ConfigMigratorTest {
    private static final Path BUNDLED = Path.of("src", "main", "resources", "config.yml");

    @TempDir
    Path directory;

    @Test
    void appendsOnlyMissingTopLevelSections() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, "storage:\n  database-file: custom.db\n");

        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertTrue(ConfigMigrator.migrate(file, bundled));
        }

        String migrated = Files.readString(file);
        assertTrue(migrated.startsWith("storage:\n  database-file: custom.db"));
        assertTrue(migrated.contains("country:"));
        assertTrue(migrated.contains("reputation:"));
        assertTrue(migrated.contains("升级新增"));
        assertTrue(migrated.indexOf("storage:") == migrated.lastIndexOf("storage:"));

        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertFalse(ConfigMigrator.migrate(file, bundled));
        }
    }

    @Test
    void leavesACompleteFileAlone() throws Exception {
        Path file = directory.resolve("full.yml");
        Files.copy(BUNDLED, file);
        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertFalse(ConfigMigrator.migrate(file, bundled));
        }
    }

    @Test
    void addsMissingChildrenToAnExistingSection() throws Exception {
        Path file = directory.resolve("partial.yml");
        Files.writeString(file, "reputation:\n  enabled: true\n\nstorage:\n  database-file: keep.db\n");

        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertTrue(ConfigMigrator.migrate(file, bundled));
        }

        String migrated = Files.readString(file);
        assertTrue(migrated.contains("proxycheck:"));
        assertTrue(migrated.contains("isproxyip:"));
        assertTrue(migrated.contains("ipinfo:"));
        assertTrue(migrated.contains("database-file: keep.db"));
        assertTrue(migrated.indexOf("proxycheck:") < migrated.indexOf("storage:"));
        // the user's own value must survive
        assertTrue(migrated.contains("reputation:\n  enabled: true"));
    }

    @Test
    void renamesLegacyDatacenterToBuiltin() throws Exception {
        Path file = directory.resolve("legacy.yml");
        Files.writeString(file, "datacenter:\n  enabled: false\n  block-providers:\n    - tor\n  block-asns:\n    - 24940\nreputation:\n  block-asns:\n    - 1234\n");
        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertTrue(ConfigMigrator.migrate(file, bundled));
        }
        String migrated = Files.readString(file);
        assertFalse(migrated.contains("\ndatacenter:"));
        assertTrue(migrated.contains("builtin:"));
        assertTrue(migrated.contains("enabled: false"));
        assertTrue(migrated.contains("- tor"));
        // Legacy ASN lists stay in place; the default top-level block-asns is not appended on top.
        assertFalse(migrated.contains("\nblock-asns:"));
    }
}