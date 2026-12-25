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
