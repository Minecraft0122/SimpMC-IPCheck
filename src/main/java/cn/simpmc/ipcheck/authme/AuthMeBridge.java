package cn.simpmc.ipcheck.authme;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;

import org.bukkit.plugin.Plugin;

import cn.simpmc.ipcheck.model.AuthProfile;
import fr.xephi.authme.api.v3.AuthMeApi;
import fr.xephi.authme.api.v3.AuthMePlayer;

/**
 * Thin read-only wrapper around the AuthMe API. Registration IPs are immutable,
 * so successful lookups are cached forever and misses for a few minutes only.
 */
public final class AuthMeBridge {
    private static final long NEGATIVE_CACHE_MILLIS = 5L * 60L * 1000L;

    private record CachedIp(Optional<String> value, long expiresAt) {
    }

    private final Plugin plugin;
    private final Map<String, CachedIp> registrationIps = new ConcurrentHashMap<>();
    private volatile AuthMeApi api;

    public AuthMeBridge(Plugin plugin) {
        this.plugin = plugin;
    }

    /** @return true when AuthMe is enabled and its API singleton is ready */
    public boolean enable() {
        if (plugin.getServer().getPluginManager().getPlugin("AuthMe") == null) {
            return false;
        }
        AuthMeApi instance = AuthMeApi.getInstance();
        if (instance == null) {
            return false;
        }
        api = instance;
        return true;
    }

    public boolean available() {
        return api != null;
    }

    public Optional<AuthProfile> profile(String playerName) {
        AuthMeApi instance = api;
        if (instance == null || playerName == null || playerName.isBlank()) {
            return Optional.empty();
        }
        try {
            return instance.getPlayerInfo(playerName).map(AuthMeBridge::toProfile);
        } catch (RuntimeException exception) {
            plugin.getLogger().log(Level.WARNING, "AuthMe 查询失败：" + playerName, exception);
            return Optional.empty();
        }
    }

    public boolean registered(String playerName) {
        AuthMeApi instance = api;
        if (instance == null || playerName == null) {
            return false;
        }
        try {
            return instance.isRegistered(playerName);
        } catch (RuntimeException exception) {
            plugin.getLogger().log(Level.WARNING, "AuthMe 注册状态检查失败：" + playerName, exception);
            return false;
        }
    }

    /** The IP the account was registered with, i.e. the address of its first login. */
    public Optional<String> registrationIp(String playerName) {
        AuthMeApi instance = api;
        if (instance == null || playerName == null) {
            return Optional.empty();
        }
        String key = playerName.toLowerCase(Locale.ROOT);
        long now = System.currentTimeMillis();
        CachedIp cached = registrationIps.get(key);
        if (cached != null && cached.expiresAt() > now) {
            return cached.value();
        }
        Optional<String> value = profile(playerName).flatMap(AuthProfile::registrationIp);
        registrationIps.put(key, new CachedIp(value,
                value.isPresent() ? Long.MAX_VALUE : now + NEGATIVE_CACHE_MILLIS));
        return value;
    }

    /**
     * Cache-only variant: never touches the AuthMe database. Used on the login
     * thread, where a slow query would stall every other plugin's global tasks.
     */
    public Optional<String> cachedRegistrationIp(String playerName) {
        if (playerName == null) {
            return Optional.empty();
        }
        CachedIp cached = registrationIps.get(playerName.toLowerCase(Locale.ROOT));
        if (cached == null || cached.expiresAt() <= System.currentTimeMillis()) {
            return Optional.empty();
        }
        return cached.value();
    }

    /** Accounts whose last AuthMe login used this exact address. */
    public List<String> namesByIp(String ip) {
        AuthMeApi instance = api;
        if (instance == null || ip == null) {
            return List.of();
        }
        try {
            List<String> names = instance.getNamesByIp(ip);
            return names == null ? List.of() : List.copyOf(names);
        } catch (RuntimeException exception) {
            plugin.getLogger().log(Level.WARNING, "AuthMe IP 反查失败：" + ip, exception);
            return List.of();
        }
    }

    /** Every account name AuthMe knows about, used by the offline scan command. */
    public List<String> registeredNames() {
        AuthMeApi instance = api;
        if (instance == null) {
            return List.of();
        }
        try {
            List<String> names = instance.getRegisteredRealNames();
            return names == null ? List.of() : List.copyOf(names);
        } catch (RuntimeException exception) {
            plugin.getLogger().log(Level.WARNING, "AuthMe 账号列表读取失败", exception);
            return List.of();
        }
    }

    /**
     * Removes the AuthMe registration of an account. Only called by the explicit
     * {@code /ipcheck purge confirm} command.
     */
    public boolean unregister(String playerName) {
        AuthMeApi instance = api;
        if (instance == null || playerName == null || playerName.isBlank()) {
            return false;
        }
        try {
            instance.forceUnregister(playerName);
            registrationIps.remove(playerName.toLowerCase(Locale.ROOT));
            return true;
        } catch (RuntimeException exception) {
            plugin.getLogger().log(Level.WARNING, "AuthMe 注销失败：" + playerName, exception);
            return false;
        }
    }

    private static AuthProfile toProfile(AuthMePlayer player) {
        return new AuthProfile(
                player.getName(),
                player.getUuid(),
                player.getRegistrationDate(),
                player.getRegistrationIpAddress(),
                player.getLastLoginDate(),
                player.getLastLoginIpAddress());
    }
}
