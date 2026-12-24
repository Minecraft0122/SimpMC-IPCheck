package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.command.IpCheckCommand;

class PurgeCategoryTest {
    @Test
    void mapsAliasesToFindingKinds() {
        assertEquals("DATACENTER", IpCheckCommand.purgeCategory("cloud"));
        assertEquals("DATACENTER", IpCheckCommand.purgeCategory("云厂商"));
        assertEquals("DATACENTER", IpCheckCommand.purgeCategory("idc"));
        assertEquals("COUNTRY", IpCheckCommand.purgeCategory("country"));
        assertEquals("COUNTRY", IpCheckCommand.purgeCategory("地理位置"));
        assertEquals("REPUTATION", IpCheckCommand.purgeCategory("reputation"));
        assertEquals("REPUTATION", IpCheckCommand.purgeCategory("vpn"));
        assertEquals("REPUTATION", IpCheckCommand.purgeCategory("tor"));
        assertEquals("all", IpCheckCommand.purgeCategory("all"));
        assertNull(IpCheckCommand.purgeCategory("confirm"));
        assertNull(IpCheckCommand.purgeCategory("nonsense"));
    }
}