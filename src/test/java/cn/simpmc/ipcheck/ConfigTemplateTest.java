package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

/** Guards the shipped YAML templates against typos and missing keys. */
class ConfigTemplateTest {
    private static final Path RESOURCES = Path.of("src", "main", "resources");

    private static YamlConfiguration load(String file) {
        return YamlConfiguration.loadConfiguration(RESOURCES.resolve(file).toFile());
    }

    @Test
    void configTemplateLoads() {
        YamlConfiguration config = load("config.yml");
        assertEquals(4, config.getInt("config-version"));
        assertTrue(config.getBoolean("registration.block-noncompliant"));
        assertEquals("ipcheck.db", config.getString("storage.database-file"));
        assertTrue(config.getBoolean("rules.check-registration-ip"));
        assertFalse(config.contains("country.enabled"));
        assertTrue(config.getBoolean("enforcement.login.proxy"));
        assertTrue(config.getBoolean("enforcement.login.public-proxy"));
        assertTrue(config.getBoolean("enforcement.login.vpn"));
        assertFalse(config.getBoolean("enforcement.login.hosting"));
        assertTrue(config.getBoolean("enforcement.login.tor"));
        assertTrue(config.getBoolean("enforcement.login.country"));
        assertTrue(config.getBoolean("enforcement.register.proxy"));
        assertTrue(config.getBoolean("enforcement.register.public-proxy"));
        assertTrue(config.getBoolean("enforcement.register.vpn"));
        assertTrue(config.getBoolean("enforcement.register.hosting"));
        assertTrue(config.getBoolean("enforcement.register.tor"));
        assertTrue(config.getBoolean("enforcement.register.country"));
        assertTrue(config.getStringList("country.allowed").contains("CN"));
        assertTrue(config.getBoolean("rules.blacklist-enabled"));
        assertFalse(config.getBoolean("rules.whitelist.enabled"));

        assertTrue(config.getBoolean("builtin.enabled"));
        assertTrue(config.getBoolean("builtin.update.enabled"));
        assertEquals(24, config.getInt("builtin.update.interval-hours"));
        assertTrue(config.getBoolean("builtin.update.cloudflare"));
        assertFalse(config.getStringList("builtin.update.fallback-urls").isEmpty());
        assertTrue(config.getInt("builtin.update.timeout-seconds") <= 15);
        assertFalse(config.getStringList("builtin.block-providers").isEmpty());

        assertEquals(12, config.getIntegerList("block-asns").size());
        assertEquals(43200, config.getInt("reputation.cache-seconds"));
        assertEquals(1, config.getInt("reputation.min-confirmations"));
        assertTrue(config.getBoolean("reputation.stop-on-block"));
        assertFalse(config.contains("reputation.block-vpn"));
        assertFalse(config.contains("reputation.block-hosting"));
        assertFalse(config.getBoolean("reputation.iphub.enabled"));
        assertEquals("", config.getString("reputation.iphub.api-key"));
        assertEquals("", config.getString("reputation.cloudflare-asn.api-token"));

        assertTrue(config.getBoolean("alts.alert.enabled"));
        assertTrue(config.getBoolean("audit.enabled"));
        assertTrue(config.getBoolean("audit.record-attempts"));
        assertFalse(config.getBoolean("geo.enabled"));
        assertTrue(config.getString("geo.endpoint", "").contains("%ip%"));
        assertEquals("控制台", config.getString("console-name"));
    }

    @Test
    void pluginDescriptorLoads() {
        YamlConfiguration plugin = load("plugin.yml");
        assertEquals("SimpMC-IPCheck", plugin.getString("name"));
        assertEquals("cn.simpmc.ipcheck.IpCheckPlugin", plugin.getString("main"));
        // Paper 目标，不再声明 Folia 支持
        assertFalse(plugin.getBoolean("folia-supported"));
        assertEquals("26.1", plugin.getString("api-version"));
        assertNotNull(plugin.getConfigurationSection("commands.ipcheck"));
        var permissions = plugin.getConfigurationSection("permissions");
        assertNotNull(permissions);
        assertTrue(permissions.contains("ipcheck.*"));
        assertTrue(permissions.contains("ipcheck.bypass"));
        assertTrue(permissions.contains("ipcheck.scan"));
        assertTrue(permissions.contains("ipcheck.whitelist"));
    }

    @Test
    void messagesTemplateHasTheKeysTheCodeUses() {
        YamlConfiguration messages = load("messages.yml");
        assertEquals(3, messages.getInt("messages-version"));
        for (String key : new String[] {
                "prefix", "no-permission", "player-not-found", "help-check", "check-header",
                "check-reputation", "check-reputation-blocked", "check-reputation-allowed",
                "login-denied-datacenter",
                "login-denied-history-datacenter", "login-denied-reputation",
                "login-denied-history-reputation", "alert-join", "scan-done",
                "findings-header", "findings-line", "attempts-header", "attempts-line",
                "attempts-bypassed", "login-denied-country", "check-country", "contact",
                "login-denied-blacklist", "login-denied-history-datacenter"}) {
            assertTrue(messages.isString(key), "missing message key: " + key);
        }
    }
}
