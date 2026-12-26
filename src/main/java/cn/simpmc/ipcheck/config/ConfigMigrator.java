package cn.simpmc.ipcheck.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Adds configuration that a newer plugin version introduced, without touching
 * existing lines. Whole missing top-level sections are appended, and a missing
 * second-level entry is inserted into its existing section - both as raw text so
 * the Chinese comments survive (a YAML re-serialization would drop them).
 */
public final class ConfigMigrator {
    private static final Pattern TOP_LEVEL = Pattern.compile("^([A-Za-z0-9_-]+):");
    private static final Pattern SECOND_LEVEL = Pattern.compile("^ {2}([A-Za-z0-9_-]+):");
    public record Section(String key, List<String> lines, Map<String, List<String>> children) {
    }

    private ConfigMigrator() {
    }

    /** @return true when the file was modified */
    public static boolean migrate(Path file, InputStream bundled) throws IOException {
        List<String> userLines = new ArrayList<>(Files.readAllLines(file, StandardCharsets.UTF_8));
        List<String> bundledLines = readAll(bundled);
        List<Section> sections = parse(bundledLines);
        if (sections.isEmpty()) {
            return false;
        }

        Map<String, int[]> userRanges = sectionRanges(userLines);
        Set<String> userKeys = userRanges.keySet();
        boolean changed = false;

        // "datacenter" was renamed to "builtin": rename the section in place so
        // the user's own values survive instead of getting the default block.
        if (userKeys.contains("datacenter") && !userKeys.contains("builtin")) {
            for (int index = 0; index < userLines.size(); index++) {
                if (userLines.get(index).startsWith("datacenter:")) {
                    userLines.set(index, "builtin:" + userLines.get(index).substring("datacenter:".length()));
                    break;
                }
            }
            changed = true;
            userRanges = sectionRanges(userLines);
            userKeys = userRanges.keySet();
        }

        // Old enforcement switches only covered login. Convert them into the new
        // login / register matrix (register starts strict) and drop the old keys.
        if (!userKeys.contains("enforcement") && hasLegacyEnforcement(userLines, userRanges)) {
            List<String> block = legacyEnforcementBlock(userLines, userRanges);
            List<String> bundledKeys = sections.stream().map(Section::key).toList();
            int at = insertionIndex(userLines, userRanges, bundledKeys, "enforcement");
            userLines.addAll(at, block);
            userLines = withoutLegacyEnforcement(userLines);
            userRanges = sectionRanges(userLines);
            userKeys = userRanges.keySet();
            changed = true;
        }

        // The old registration-wide switch is gone; enforcement.register.* decides
        // what blocks a registration now. Drop the obsolete section from old files.
        List<String> cleaned = withoutLegacyRegistration(userLines);
        if (cleaned != userLines) {
            userLines = cleaned;
            userRanges = sectionRanges(userLines);
            userKeys = userRanges.keySet();
            changed = true;
        }

        // Older versions kept ASN lists inside sections; when present, the code
        // still merges them, so do not append a default top-level list on top.
        boolean legacyAsns = hasChild(userLines, userRanges, "builtin", "block-asns")
                || hasChild(userLines, userRanges, "reputation", "block-asns");
        List<Section> missingSections = new ArrayList<>();
        List<Section> existingSections = new ArrayList<>();
        for (Section section : sections) {
            if ("block-asns".equals(section.key()) && legacyAsns) {
                continue;
            }
            if (userKeys.contains(section.key())) {
                existingSections.add(section);
            } else {
                missingSections.add(section);
            }
        }

        // Insert child entries bottom-up so earlier line numbers stay valid.
        for (int index = existingSections.size() - 1; index >= 0; index--) {
            Section section = existingSections.get(index);
            int[] range = userRanges.get(section.key());
            Set<String> userChildren = childKeys(userLines, range[0], range[1]);
            List<String> additions = new ArrayList<>();
            for (Map.Entry<String, List<String>> child : section.children().entrySet()) {
                if (!userChildren.contains(child.getKey())) {
                    additions.addAll(child.getValue());
                }
            }
            if (!additions.isEmpty()) {
                userLines.addAll(range[1], additions);
                changed = true;
                userRanges = sectionRanges(userLines);
            }
        }

        if (!missingSections.isEmpty()) {
            List<String> bundledKeys = sections.stream().map(Section::key).toList();
            for (Section section : missingSections) {
                List<String> block = bundledBlock(bundledLines, section.key());
                if (block.isEmpty()) {
                    continue;
                }
                // Put the new section where the bundled template has it, i.e. right
                // after its preceding section (and before that section's trailing
                // comments), instead of appending it at the end of the file.
                int insertAt = insertionIndex(userLines, userRanges, bundledKeys, section.key());
                userLines.addAll(insertAt, block);
                userRanges = sectionRanges(userLines);
                changed = true;
            }
        }

        if (!changed) {
            return false;
        }
        StringBuilder output = new StringBuilder();
        for (String line : userLines) {
            output.append(line).append('\n');
        }
        Files.writeString(file, output.toString(), StandardCharsets.UTF_8);
        return true;
    }

    public static List<Section> parse(List<String> lines) {
        List<Section> sections = new ArrayList<>();
        String key = null;
        List<String> block = new ArrayList<>();
        List<String> pendingComments = new ArrayList<>();
        for (String line : lines) {
            Matcher top = TOP_LEVEL.matcher(line);
            if (top.find()) {
                if (key != null) {
                    sections.add(new Section(key, block, children(block)));
                }
                pendingComments.clear();
                key = top.group(1);
                block = new ArrayList<>(pendingComments);
                block.add(line);
            } else if (key != null) {
                block.add(line);
            } else if (line.trim().startsWith("#") || line.trim().isEmpty()) {
                pendingComments.add(line);
            }
        }
        if (key != null) {
            sections.add(new Section(key, block, children(block)));
        }
        return sections;
    }

    private static Map<String, List<String>> children(List<String> sectionLines) {
        Map<String, List<String>> children = new LinkedHashMap<>();
        String key = null;
        List<String> block = new ArrayList<>();
        List<String> pendingComments = new ArrayList<>();
        for (String line : sectionLines) {
            Matcher second = SECOND_LEVEL.matcher(line);
            if (second.find()) {
                if (key != null) {
                    children.put(key, block);
                }
                key = second.group(1);
                block = new ArrayList<>(pendingComments);
                pendingComments.clear();
                block.add(line);
            } else if (key != null) {
                block.add(line);
            } else if (line.trim().startsWith("#") || line.trim().isEmpty()) {
                pendingComments.add(line);
            }
        }
        if (key != null) {
            children.put(key, block);
        }
        return children;
    }

    private static Map<String, int[]> sectionRanges(List<String> lines) {
        Map<String, int[]> ranges = new LinkedHashMap<>();
        String current = null;
        int start = -1;
        for (int index = 0; index < lines.size(); index++) {
            Matcher top = TOP_LEVEL.matcher(lines.get(index));
            if (top.find()) {
                if (current != null) {
                    ranges.put(current, new int[] {start, index});
                }
                current = top.group(1);
                start = index;
            }
        }
        if (current != null) {
            ranges.put(current, new int[] {start, lines.size()});
        }
        return ranges;
    }

    private static Set<String> childKeys(List<String> lines, int start, int end) {
        Set<String> keys = new LinkedHashSet<>();
        for (int index = start; index < end && index < lines.size(); index++) {
            Matcher second = SECOND_LEVEL.matcher(lines.get(index));
            if (second.find()) {
                keys.add(second.group(1));
            }
        }
        return keys;
    }

    private static boolean hasChild(List<String> lines, Map<String, int[]> ranges, String section,
                                    String child) {
        int[] range = ranges.get(section);
        if (range == null) {
            return false;
        }
        return childKeys(lines, range[0], range[1]).contains(child);
    }

    private static boolean hasLegacyEnforcement(List<String> lines, Map<String, int[]> ranges) {
        int[] reputation = ranges.get("reputation");
        if (reputation != null) {
            for (String key : List.of("block-proxy", "block-vpn", "block-hosting", "block-tor",
                    "block-public-proxy")) {
                if (findChild(lines, reputation, key) >= 0) {
                    return true;
                }
            }
        }
        int[] country = ranges.get("country");
        return country != null && findChild(lines, country, "enabled") >= 0;
    }

    /** @return line index of a two-space-indented {@code key:} inside the range, or -1 */
    private static int findChild(List<String> lines, int[] range, String key) {
        Pattern pattern = Pattern.compile("^ {2}" + Pattern.quote(key) + ":(.*)$");
        for (int index = range[0]; index < range[1]; index++) {
            if (pattern.matcher(lines.get(index)).matches()) {
                return index;
            }
        }
        return -1;
    }

    private static boolean childBool(List<String> lines, Map<String, int[]> ranges, String section,
                                     String key, boolean fallback) {
        int[] range = ranges.get(section);
        if (range == null) {
            return fallback;
        }
        int index = findChild(lines, range, key);
        if (index < 0) {
            return fallback;
        }
        String value = lines.get(index).substring(lines.get(index).indexOf(':') + 1).trim();
        return value.equalsIgnoreCase("true") || value.equalsIgnoreCase("false")
                ? Boolean.parseBoolean(value) : fallback;
    }

    private static List<String> legacyEnforcementBlock(List<String> lines, Map<String, int[]> ranges) {
        String proxy = String.valueOf(childBool(lines, ranges, "reputation", "block-proxy", true));
        String publicProxy = String.valueOf(childBool(lines, ranges, "reputation",
                "block-public-proxy", true));
        String vpn = String.valueOf(childBool(lines, ranges, "reputation", "block-vpn", true));
        String hosting = String.valueOf(childBool(lines, ranges, "reputation", "block-hosting", false));
        String tor = String.valueOf(childBool(lines, ranges, "reputation", "block-tor", true));
        String country = String.valueOf(childBool(lines, ranges, "country", "enabled", true));
        List<String> block = new ArrayList<>(List.of(
                "# 各类违规的拦截开关：登录与注册分别控制",
                "# 登录 = 登录被拒 + 进服后的异步复核；注册 = 注册新账号被拒",
                "# proxy 代理 / public-proxy 公开代理 / vpn / tor",
                "# hosting：API 渠道的 hosting 标记 + 内置机房/IDC 网段库（两者合并受这一个开关控制）",
                "# country：属地不在 country.allowed 内",
                "enforcement:",
                "  login:",
                "    proxy: " + proxy,
                "    public-proxy: " + publicProxy,
                "    vpn: " + vpn,
                "    hosting: " + hosting,
                "    tor: " + tor,
                "    country: " + country,
                "  register:",
                "    proxy: true",
                "    public-proxy: true",
                "    vpn: true",
                "    hosting: true",
                "    tor: true",
                "    country: true",
                ""));
        return block;
    }

    /** Drops the superseded login-wide switches (and the comment above them). */
    private static List<String> withoutLegacyEnforcement(List<String> lines) {
        Set<Integer> drop = new LinkedHashSet<>();
        Map<String, int[]> ranges = sectionRanges(lines);
        int[] reputation = ranges.get("reputation");
        if (reputation != null) {
            boolean first = true;
            for (String key : List.of("block-proxy", "block-vpn", "block-hosting", "block-tor",
                    "block-public-proxy")) {
                int index = findChild(lines, reputation, key);
                if (index >= 0) {
                    if (first) {
                        int comment = index - 1;
                        while (comment >= reputation[0] && lines.get(comment).trim().startsWith("#")) {
                            drop.add(comment);
                            comment--;
                        }
                        first = false;
                    }
                    drop.add(index);
                }
            }
        }
        int[] country = ranges.get("country");
        if (country != null) {
            int index = findChild(lines, country, "enabled");
            if (index >= 0) {
                drop.add(index);
            }
        }
        List<String> kept = new ArrayList<>(lines.size());
        for (int index = 0; index < lines.size(); index++) {
            if (!drop.contains(index)) {
                kept.add(lines.get(index));
            }
        }
        return kept;
    }

    /** Removes the obsolete {@code registration.block-noncompliant} section. */
    private static List<String> withoutLegacyRegistration(List<String> lines) {
        int[] range = sectionRanges(lines).get("registration");
        if (range == null || findChild(lines, range, "block-noncompliant") < 0) {
            return lines;
        }
        int start = range[0];
        while (start > 0 && lines.get(start - 1).trim().startsWith("#")) {
            start--;
        }
        int end = range[1];
        while (end > range[0] + 1
                && (lines.get(end - 1).isBlank() || lines.get(end - 1).trim().startsWith("#"))) {
            end--;
        }
        List<String> kept = new ArrayList<>(lines.size());
        for (int index = 0; index < lines.size(); index++) {
            if (index < start || index >= end) {
                kept.add(lines.get(index));
            }
        }
        return kept;
    }

    /** The bundled block for a top-level key, including its directly preceding comments. */
    private static List<String> bundledBlock(List<String> bundled, String key) {
        int keyLine = -1;
        for (int index = 0; index < bundled.size(); index++) {
            Matcher top = TOP_LEVEL.matcher(bundled.get(index));
            if (top.find() && top.group(1).equals(key)) {
                keyLine = index;
                break;
            }
        }
        if (keyLine < 0) {
            return List.of();
        }
        int head = keyLine;
        while (head > 0) {
            String previous = bundled.get(head - 1);
            if (previous.isBlank() || previous.trim().startsWith("#")) {
                head--;
            } else {
                break;
            }
        }
        int end = keyLine + 1;
        while (end < bundled.size() && !TOP_LEVEL.matcher(bundled.get(end)).find()) {
            end++;
        }
        while (end > keyLine + 1 && bundled.get(end - 1).isBlank()) {
            end--;
        }
        List<String> block = new ArrayList<>(bundled.subList(head, end));
        block.add("");
        return block;
    }

    /** Where a missing section belongs in the user file, following the bundled order. */
    private static int insertionIndex(List<String> userLines, Map<String, int[]> ranges,
                                      List<String> bundledKeys, String key) {
        int position = bundledKeys.indexOf(key);
        for (int index = position - 1; index >= 0; index--) {
            int[] range = ranges.get(bundledKeys.get(index));
            if (range != null) {
                int at = range[1];
                while (at > range[0]) {
                    String previous = userLines.get(at - 1);
                    if (previous.isBlank() || previous.trim().startsWith("#")) {
                        at--;
                    } else {
                        break;
                    }
                }
                return at;
            }
        }
        for (int index = position + 1; index < bundledKeys.size(); index++) {
            int[] range = ranges.get(bundledKeys.get(index));
            if (range != null) {
                int at = range[0];
                while (at > 0) {
                    String previous = userLines.get(at - 1);
                    if (previous.isBlank() || previous.trim().startsWith("#")) {
                        at--;
                    } else {
                        break;
                    }
                }
                return at;
            }
        }
        return userLines.size();
    }

    private static List<String> readAll(InputStream stream) throws IOException {
        return new String(stream.readAllBytes(), StandardCharsets.UTF_8).lines().toList();
    }
}
