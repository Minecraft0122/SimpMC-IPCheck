package cn.simpmc.ipcheck.whitelist;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.InvalidConfigurationException;
import org.bukkit.configuration.file.YamlConfiguration;

import cn.simpmc.ipcheck.rules.BypassList;

/**
 * Player whitelist kept in its own {@code whitelist.yml}. Written by hand on
 * purpose so the Chinese comments survive every save.
 */
public final class WhitelistFile {
    private static final String HEADER = String.join("\n",
            "# 玩家白名单",
            "# 这里的玩家可以绕过全部 IP 检查（规则、机房库、代理检测），",
            "# 但进服请求仍会记录，并标记为「白名单放行」。",
            "# players：每行一个 UUID 或玩家名，不区分大小写。",
            "# display：仅用于列表显示名字，插件自动维护，可手工修改。",
            "");

    private final Path file;
    private final List<String> players = new ArrayList<>();
    private final Map<String, String> display = new LinkedHashMap<>();

    public WhitelistFile(Path file) {
        this.file = file;
    }

    public void load() throws IOException {
        players.clear();
        display.clear();
        if (!Files.isRegularFile(file)) {
            save();
            return;
        }
        YamlConfiguration yaml = new YamlConfiguration();
        try {
            yaml.load(file.toFile());
        } catch (InvalidConfigurationException exception) {
            throw new IOException("白名单文件格式错误：" + file, exception);
        }
        for (String value : yaml.getStringList("players")) {
            if (value != null && !value.isBlank()) {
                players.add(value.trim());
            }
        }
        ConfigurationSection section = yaml.getConfigurationSection("display");
        if (section != null) {
            for (String key : section.getKeys(false)) {
                String label = section.getString(key);
                if (label != null && !label.isBlank()) {
                    display.put(key, label);
                }
            }
        }
    }

    public void save() throws IOException {
        StringBuilder builder = new StringBuilder(HEADER);
        builder.append("players:");
        if (players.isEmpty()) {
            builder.append(" []");
        }
        builder.append('\n');
        for (String player : players) {
            builder.append("  - \"").append(sanitize(player)).append("\"\n");
        }
        builder.append("\ndisplay:");
        if (display.isEmpty()) {
            builder.append(" {}");
        }
        builder.append('\n');
        for (Map.Entry<String, String> entry : display.entrySet()) {
            builder.append("  \"").append(sanitize(entry.getKey())).append("\": \"")
                    .append(sanitize(entry.getValue())).append("\"\n");
        }
        Path parent = file.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(file, builder.toString(), StandardCharsets.UTF_8);
    }

    /** @return true when the entry was added, false when it already existed */
    public boolean add(String value, String label) {
        String normalized = value == null ? "" : value.trim();
        if (normalized.isEmpty()) {
            return false;
        }
        if (label != null && !label.isBlank()) {
            display.put(normalized, label.trim());
        }
        for (String existing : players) {
            if (existing.equalsIgnoreCase(normalized)) {
                return false;
            }
        }
        players.add(normalized);
        return true;
    }

    public boolean remove(String value) {
        String normalized = value == null ? "" : value.trim();
        boolean removed = players.removeIf(existing -> existing.equalsIgnoreCase(normalized));
        display.remove(normalized);
        return removed;
    }

    public boolean contains(String value) {
        String normalized = value == null ? "" : value.trim();
        return players.stream().anyMatch(existing -> existing.equalsIgnoreCase(normalized));
    }

    public List<Entry> entries() {
        List<Entry> entries = new ArrayList<>(players.size());
        for (String player : players) {
            entries.add(new Entry(player, display.get(player)));
        }
        return entries;
    }

    public BypassList toBypassList() {
        return new BypassList(players);
    }

    public record Entry(String value, String label) {
    }

    private static String sanitize(String value) {
        return value.replace("\\", "").replace("\"", "").replace("\n", "").replace("\r", "");
    }
}
