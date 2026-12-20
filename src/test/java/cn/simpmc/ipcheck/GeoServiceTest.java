package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.geo.GeoService;
import cn.simpmc.ipcheck.model.GeoInfo;

class GeoServiceTest {
    @Test
    void parsesASuccessfulResponse() {
        String payload = """
                {"status":"success","country":"Japan","regionName":"Tokyo","city":"Tokyo",
                 "isp":"Example ISP","as":"AS12345 Example","proxy":true,"hosting":false,
                 "query":"203.0.113.9"}""";
        Optional<GeoInfo> info = GeoService.parse(payload);
        assertTrue(info.isPresent());
        assertEquals("Japan", info.get().country());
        assertEquals("203.0.113.9", info.get().ip());
        assertTrue(info.get().proxy());
        assertFalse(info.get().hosting());
    }

    @Test
    void ignoresFailuresAndGarbage() {
        assertTrue(GeoService.parse("{\"status\":\"fail\",\"message\":\"reserved range\"}").isEmpty());
        assertTrue(GeoService.parse("not json").isEmpty());
        assertTrue(GeoService.parse("").isEmpty());
    }
}
