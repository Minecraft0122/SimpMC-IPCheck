package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.command.IpCheckCommand;

class ScanProgressIntervalTest {
    @Test
    void intervalScalesWithAccountCount() {
        assertEquals(200L, IpCheckCommand.scanProgressTicks(0));      // <1k  -> 10s
        assertEquals(200L, IpCheckCommand.scanProgressTicks(999));
        assertEquals(600L, IpCheckCommand.scanProgressTicks(1000));   // <5k  -> 30s
        assertEquals(600L, IpCheckCommand.scanProgressTicks(4999));
        assertEquals(1200L, IpCheckCommand.scanProgressTicks(5000));  // <10k -> 60s
        assertEquals(1200L, IpCheckCommand.scanProgressTicks(9999));
        assertEquals(1800L, IpCheckCommand.scanProgressTicks(10000)); // <15k -> 90s
        assertEquals(1800L, IpCheckCommand.scanProgressTicks(14999));
        assertEquals(2400L, IpCheckCommand.scanProgressTicks(15000)); // <20k -> 120s
        assertEquals(2400L, IpCheckCommand.scanProgressTicks(19999));
        assertEquals(6000L, IpCheckCommand.scanProgressTicks(20000)); // <50k -> 300s
        assertEquals(6000L, IpCheckCommand.scanProgressTicks(49999));
        assertEquals(6000L, IpCheckCommand.scanProgressTicks(50000)); // cap 300s
    }
}
