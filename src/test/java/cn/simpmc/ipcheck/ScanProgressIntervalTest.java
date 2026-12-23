package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.command.IpCheckCommand;

class ScanProgressIntervalTest {
    @Test
    void intervalScalesWithAccountCount() {
        assertEquals(200L, IpCheckCommand.scanProgressTicks(0));
        assertEquals(200L, IpCheckCommand.scanProgressTicks(1999));
        assertEquals(300L, IpCheckCommand.scanProgressTicks(2000));
        assertEquals(300L, IpCheckCommand.scanProgressTicks(4999));
        assertEquals(600L, IpCheckCommand.scanProgressTicks(5000));
        assertEquals(600L, IpCheckCommand.scanProgressTicks(9999));
        assertEquals(600L, IpCheckCommand.scanProgressTicks(12199));
    }
}