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
    void insertsMissingTopLevelSectionsInBundledOrder() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, "storage:\n  database-file: custom.db\n");

        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertTrue(ConfigMigrator.migrate(file, bundled));
        }

        String migrated = Files.readString(file);
        assertTrue(migrated.contains("database-file: custom.db"));
        assertTrue(migrated.contains("country:"));
        assertTrue(migrated.contains("reputation:"));
        assertFalse(migrated.contains("升级新增"));
        assertTrue(migrated.indexOf("storage:") == migrated.lastIndexOf("storage:"));
        // New sections sit at their template position instead of at the file end.
        assertTrue(migrated.indexOf("storage:") < migrated.indexOf("rules:"));
        assertTrue(migrated.indexOf("rules:") < migrated.indexOf("enforcement:"));
        assertTrue(migrated.indexOf("enforcement:") < migrated.indexOf("country:"));
        assertTrue(migrated.indexOf("country:") < migrated.indexOf("reputation:"));
        // The section's own comment block travels with it.
        assertTrue(migrated.contains("# 各类违规的拦截开关"));
        assertTrue(migrated.indexOf("# 各类违规的拦截开关") < migrated.indexOf("enforcement:"));
        assertTrue(migrated.indexOf("enforcement:") < migrated.indexOf("# 国家/地区检查"));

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

    @Test
    void convertsLegacyEnforcementSwitches() throws Exception {
        Path file = directory.resolve("legacy-enforcement.yml");
        Files.writeString(file, "reputation:\n  enabled: true\n  block-proxy: true\n  block-vpn: false\n"
                + "  block-hosting: false\n  block-tor: true\n  block-public-proxy: false\n\n"
                + "country:\n  enabled: false\n  allowed:\n    - CN\n");
        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertTrue(ConfigMigrator.migrate(file, bundled));
        }
        String migrated = Files.readString(file);
        assertFalse(migrated.contains("block-vpn:"));
        assertFalse(migrated.contains("block-public-proxy:"));
        assertFalse(migrated.contains("country:\n  enabled:"));
        int start = migrated.indexOf("enforcement:");
        assertTrue(start > 0);
        String block = migrated.substring(start);
        String login = block.substring(block.indexOf("login:"), block.indexOf("register:"));
        assertTrue(login.contains("vpn: false"));
        assertTrue(login.contains("public-proxy: false"));
        assertTrue(login.contains("country: false"));
        assertTrue(login.contains("hosting: false"));
        String register = block.substring(block.indexOf("register:"));
        assertTrue(register.contains("vpn: true"));
        assertTrue(register.contains("country: true"));
        assertTrue(migrated.indexOf("enforcement:") < migrated.indexOf("country:"));
        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertFalse(ConfigMigrator.migrate(file, bundled));
        }
    }

    @Test
    void removesTheObsoleteRegistrationSwitch() throws Exception {
        Path file = directory.resolve("v4.yml");
        Files.writeString(file, "enforcement:\n  login:\n    proxy: true\n    public-proxy: true\n"
                + "    vpn: true\n    hosting: false\n    tor: true\n    country: true\n"
                + "  register:\n    proxy: true\n    public-proxy: true\n    vpn: true\n"
                + "    hosting: true\n    tor: true\n    country: true\n\n"
                + "registration:\n  block-noncompliant: true\n\ncountry:\n  allowed:\n    - CN\n");
        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertTrue(ConfigMigrator.migrate(file, bundled));
        }
        String migrated = Files.readString(file);
        assertFalse(migrated.contains("block-noncompliant"));
        assertFalse(migrated.contains("registration:"));
        assertTrue(migrated.contains("enforcement:"));
        assertTrue(migrated.contains("country:"));
        try (InputStream bundled = Files.newInputStream(BUNDLED)) {
            assertFalse(ConfigMigrator.migrate(file, bundled));
        }
    }
}
