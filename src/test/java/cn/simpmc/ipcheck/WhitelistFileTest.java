package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import cn.simpmc.ipcheck.whitelist.WhitelistFile;

class WhitelistFileTest {
    private static final UUID ID = UUID.fromString("123e4567-e89b-12d3-a456-426614174000");

    @TempDir
    Path directory;

    @Test
    void createsTheFileWithChineseComments() throws Exception {
        Path file = directory.resolve("whitelist.yml");
        WhitelistFile whitelist = new WhitelistFile(file);
        whitelist.load();

        assertTrue(Files.isRegularFile(file));
        assertTrue(Files.readString(file).contains("玩家白名单"));
        assertTrue(whitelist.entries().isEmpty());
    }

    @Test
    void addsAndReloadsEntries() throws Exception {
        Path file = directory.resolve("whitelist.yml");
        WhitelistFile whitelist = new WhitelistFile(file);
        whitelist.load();

        assertTrue(whitelist.add("Steve", "Steve"));
        assertTrue(whitelist.add(ID.toString(), "Alex"));
        assertFalse(whitelist.add("steve", "Steve"));
        whitelist.save();

        WhitelistFile reloaded = new WhitelistFile(file);
        reloaded.load();
        assertEquals(2, reloaded.entries().size());
        assertTrue(reloaded.contains("STEVE"));
        assertTrue(reloaded.toBypassList().allows(ID, "anyone"));
        assertEquals("Alex", reloaded.entries().stream()
                .filter(entry -> entry.value().equals(ID.toString()))
                .findFirst().orElseThrow().label());
    }

    @Test
    void removesEntriesCaseInsensitively() throws Exception {
        Path file = directory.resolve("whitelist.yml");
        WhitelistFile whitelist = new WhitelistFile(file);
        whitelist.load();
        whitelist.add("Steve", "Steve");
        whitelist.save();

        assertTrue(whitelist.remove("steve"));
        whitelist.save();

        WhitelistFile reloaded = new WhitelistFile(file);
        reloaded.load();
        assertTrue(reloaded.entries().isEmpty());
        assertFalse(reloaded.remove("steve"));
    }
}
