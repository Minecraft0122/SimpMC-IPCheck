package cn.simpmc.ipcheck.util;

import java.util.List;

import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

/** Chat output helpers: direct on the main thread, scheduled from async work. */
public final class Chat {
    private Chat() {
    }

    public static void send(Plugin plugin, CommandSender sender, String message) {
        if (Bukkit.isPrimaryThread()) {
            sender.sendMessage(message);
            return;
        }
        try {
            Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(message));
        } catch (RuntimeException ignored) {
            // The plugin is shutting down.
        }
    }

    /**
     * Sends several lines. A player sees them as one block; the console keeps one
     * entry per line so the log stays readable.
     */
    public static void sendLines(Plugin plugin, CommandSender sender, List<String> lines) {
        if (lines == null || lines.isEmpty()) {
            return;
        }
        if (sender instanceof Player) {
            send(plugin, sender, String.join("\n", lines));
            return;
        }
        for (String line : lines) {
            send(plugin, sender, line);
        }
    }
}
