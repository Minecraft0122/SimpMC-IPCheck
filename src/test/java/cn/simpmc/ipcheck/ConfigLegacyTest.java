package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.config.IpCheckConfig;

/** Old config keys keep working after the builtin/block-asns rename. */
class ConfigLegacyTest {
    private static IpCheckConfig parse(String yaml) throws Exception {
        YamlConfiguration config = new YamlConfiguration();
        config.loadFromString(yaml);
        return IpCheckConfig.from(config);
    }

    @Test
    void readsTheNewNames() throws Exception {
        IpCheckConfig config = parse("""
                builtin:
                  enabled: false
                  block-providers: [tor, aws]
                block-asns: [24940, 16276]
                """);
        assertTrue(!config.builtin().enabled());
        assertEquals(List.of("tor", "aws"), config.builtin().blockProviders());
        assertEquals(List.of(24940, 16276), config.blockAsns());
    }

    @Test
    void fallsBackToTheLegacyDatacenterSection() throws Exception {
        IpCheckConfig config = parse("""
                datacenter:
                  enabled: false
                  block-providers: [tor]
                  block-asns: [24940]
                """);
        assertTrue(!config.builtin().enabled());
        assertEquals(List.of("tor"), config.builtin().blockProviders());
        // legacy datacenter.block-asns is merged into the unified list
        assertTrue(config.blockAsns().contains(24940));
    }

    @Test
    void mergesLegacyReputationAsnsIntoTheUnifiedList() throws Exception {
        IpCheckConfig config = parse("""
                reputation:
                  block-asns: [1234, 24940]
                """);
        assertEquals(List.of(1234, 24940), config.blockAsns());
    }

    @Test
    void newKeyWinsOverLegacy() throws Exception {
        IpCheckConfig config = parse("""
                block-asns: [1]
                reputation:
                  block-asns: [2]
                """);
        assertEquals(List.of(1), config.blockAsns());
    }

    @Test
    void legacySwitchesBecomeLoginChecksAndRegistrationStartsStrict() throws Exception {
        IpCheckConfig config = parse("""
                reputation:
                  block-proxy: true
                  block-vpn: false
                  block-hosting: false
                  block-tor: true
                  block-public-proxy: false
                country:
                  enabled: false
                """);
        IpCheckConfig.Checks login = config.enforcement().login();
        assertTrue(login.proxy());
        assertTrue(!login.vpn());
        assertTrue(!login.hosting());
        assertTrue(login.tor());
        assertTrue(!login.publicProxy());
        assertTrue(!login.country());
        IpCheckConfig.Checks register = config.enforcement().register();
        assertTrue(register.proxy() && register.vpn() && register.hosting() && register.tor()
                && register.publicProxy() && register.country());
    }

    @Test
    void enforcementSectionOverridesTheLegacySwitches() throws Exception {
        IpCheckConfig config = parse("""
                reputation:
                  block-vpn: false
                country:
                  enabled: false
                enforcement:
                  login:
                    vpn: true
                    country: true
                  register:
                    vpn: false
                    hosting: false
                """);
        assertTrue(config.enforcement().login().vpn());
        assertTrue(config.enforcement().login().country());
        assertTrue(!config.enforcement().register().vpn());
        assertTrue(!config.enforcement().register().hosting());
    }
}
