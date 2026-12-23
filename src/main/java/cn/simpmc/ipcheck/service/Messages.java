package cn.simpmc.ipcheck.service;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Level;

import org.bukkit.ChatColor;
import org.bukkit.configuration.InvalidConfigurationException;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Configurable, legacy-color-compatible message bundle. Missing keys are copied
 * from the bundled template on every load, so an upgraded plugin never shows a
 * raw key name to players.
 */
public final class Messages {
    private final JavaPlugin plugin;
    private volatile Map<String, String> values = Collections.emptyMap();

    public Messages(JavaPlugin plugin) {
        this.plugin = plugin;
        load();
    }

    public void load() {
        replace(loadAndMerge());
    }

    /** Merges new keys from the jar into messages.yml and returns the values. */
    public Map<String, String> loadAndMerge() {
        File file = new File(plugin.getDataFolder(), "messages.yml");
        if (!file.isFile()) {
            plugin.saveResource("messages.yml", false);
        }
        Map<String, String> bundled = readBundled();
        YamlConfiguration user = YamlConfiguration.loadConfiguration(file);
        int bundledVersion = version(bundled.get("messages-version"));
        int userVersion = user.getInt("messages-version", 1);
        if (userVersion < bundledVersion) {
            // New default texts: replace the stale template, keep a backup first.
            try {
                java.nio.file.Files.copy(file.toPath(),
                        new File(plugin.getDataFolder(), "messages.yml.bak").toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                plugin.saveResource("messages.yml", true);
                plugin.getLogger().info("messages.yml 已更新到 v" + bundledVersion
                        + "，旧文件备份为 messages.yml.bak");
            } catch (IOException exception) {
                plugin.getLogger().log(Level.WARNING, "messages.yml 自动更新失败", exception);
            }
            return read(file);
        }
        boolean changed = false;
        for (Map.Entry<String, String> entry : bundled.entrySet()) {
            if (!user.isString(entry.getKey())) {
                user.set(entry.getKey(), entry.getValue());
                changed = true;
            }
        }
        if (changed) {
            try {
                user.save(file);
            } catch (IOException exception) {
                plugin.getLogger().log(Level.WARNING, "messages.yml 补齐新增的键失败", exception);
            }
        }
        return read(file);
    }

    private static int version(String value) {
        if (value == null) {
            return 1;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException exception) {
            return 1;
        }
    }

    private Map<String, String> readBundled() {
        InputStream stream = plugin.getResource("messages.yml");
        if (stream == null) {
            return Map.of();
        }
        try (Reader reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
            YamlConfiguration yaml = new YamlConfiguration();
            yaml.load(reader);
            Map<String, String> bundled = new HashMap<>();
            for (String key : yaml.getKeys(false)) {
                String value = yaml.getString(key);
                if (value != null) {
                    bundled.put(key, value);
                }
            }
            return bundled;
        } catch (IOException | InvalidConfigurationException exception) {
            plugin.getLogger().log(Level.WARNING, "读取内置 messages.yml 失败", exception);
            return Map.of();
        }
    }

    /** Parses a message file without touching Bukkit player or server state. */
    public static Map<String, String> read(File file) {
        if (!file.isFile()) {
            throw new IllegalArgumentException("Missing message file: " + file);
        }
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(file);
        Map<String, String> loaded = new HashMap<>();
        for (String key : yaml.getKeys(false)) {
            String value = yaml.getString(key);
            if (value != null) {
                loaded.put(key, value);
            }
        }
        return Map.copyOf(loaded);
    }

    public void replace(Map<String, String> loaded) {
        values = Map.copyOf(loaded);
    }

    public String get(String key) {
        return color(values.getOrDefault(key, key));
    }

    public String format(String key, Map<String, ?> placeholders) {
        String result = get(key);
        for (Map.Entry<String, ?> entry : placeholders.entrySet()) {
            result = result.replace("%" + entry.getKey() + "%", String.valueOf(entry.getValue()));
        }
        return result;
    }

    public String prefix() {
        return get("prefix");
    }

    public String prefixed(String key, Map<String, ?> placeholders) {
        return prefix() + format(key, placeholders);
    }

    private static String color(String value) {
        return ChatColor.translateAlternateColorCodes('&', value);
    }
}
