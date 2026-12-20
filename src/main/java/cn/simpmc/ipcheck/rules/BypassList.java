package cn.simpmc.ipcheck.rules;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/**
 * Players configured to skip the IP checks. Entries may be player names or
 * UUIDs, with or without dashes, case-insensitive.
 */
public final class BypassList {
    private final Set<String> entries;

    public BypassList(Collection<String> configured) {
        Set<String> normalized = new LinkedHashSet<>();
        for (String entry : configured) {
            if (entry == null) {
                continue;
            }
            String value = entry.trim().toLowerCase(Locale.ROOT);
            if (!value.isEmpty()) {
                normalized.add(value);
                normalized.add(value.replace("-", ""));
            }
        }
        this.entries = Set.copyOf(normalized);
    }

    public static BypassList empty() {
        return new BypassList(Set.of());
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }

    public boolean allows(UUID uuid, String name) {
        if (entries.isEmpty()) {
            return false;
        }
        if (uuid != null) {
            String id = uuid.toString().toLowerCase(Locale.ROOT);
            if (entries.contains(id) || entries.contains(id.replace("-", ""))) {
                return true;
            }
        }
        return name != null && entries.contains(name.trim().toLowerCase(Locale.ROOT));
    }
}
