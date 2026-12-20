package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.rules.BypassList;

class BypassListTest {
    private static final UUID ID = UUID.fromString("123e4567-e89b-12d3-a456-426614174000");

    @Test
    void matchesNamesCaseInsensitively() {
        BypassList list = new BypassList(List.of("Steve"));
        assertTrue(list.allows(ID, "steve"));
        assertTrue(list.allows(ID, "STEVE"));
        assertFalse(list.allows(ID, "Alex"));
        assertFalse(list.allows(ID, null));
    }

    @Test
    void matchesUuidsWithOrWithoutDashes() {
        BypassList dashed = new BypassList(List.of(ID.toString()));
        assertTrue(dashed.allows(ID, "anyone"));

        BypassList plain = new BypassList(List.of("123e4567e89b12d3a456426614174000"));
        assertTrue(plain.allows(ID, "anyone"));
    }

    @Test
    void emptyListAllowsNobody() {
        BypassList list = new BypassList(List.of());
        assertTrue(list.isEmpty());
        assertFalse(list.allows(ID, "Steve"));
    }

    @Test
    void ignoresBlankEntries() {
        BypassList list = new BypassList(List.of("", "   ", "Steve"));
        assertTrue(list.allows(ID, "Steve"));
        assertFalse(list.allows(ID, ""));
    }
}
