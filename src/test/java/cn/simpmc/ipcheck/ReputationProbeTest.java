package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.reputation.ReputationProbe;
import cn.simpmc.ipcheck.reputation.ReputationResult;

class ReputationProbeTest {
    private static ReputationResult clean(String provider) {
        return new ReputationResult(provider, "203.0.113.7", false, false, false, false, false, false,
                null, "-", "-", "clean");
    }

    @Test
    void tracksCompletionUntilEveryChannelAnswered() {
        ReputationProbe probe = new ReputationProbe(List.of("a", "b", "c"));
        assertEquals(3, probe.total());
        assertEquals(0, probe.completed());
        assertFalse(probe.finished());

        probe.markCompleted();
        probe.markCompleted();
        assertEquals(2, probe.completed());
        assertFalse(probe.finished());

        probe.markCompleted();
        probe.complete(List.of(new ReputationProbe.Outcome("a", clean("a"), null)));
        assertEquals(3, probe.completed());
        assertTrue(probe.finished());
        assertEquals(1, probe.result().join().size());
    }

    @Test
    void keepsFailuresInTheResult() {
        ReputationProbe probe = new ReputationProbe(List.of("a", "b"));
        probe.complete(List.of(
                new ReputationProbe.Outcome("a", clean("a"), null),
                ReputationProbe.Outcome.failed("b", "HTTP 401")));

        List<ReputationProbe.Outcome> outcomes = probe.result().join();
        assertEquals(2, outcomes.size());
        assertTrue(outcomes.get(0).success());
        assertFalse(outcomes.get(1).success());
        assertEquals("HTTP 401", outcomes.get(1).error());
    }

    @Test
    void failedOutcomeHasAFallbackError() {
        ReputationProbe.Outcome outcome = ReputationProbe.Outcome.failed("x", null);
        assertFalse(outcome.success());
        assertEquals("无响应", outcome.error());
    }
}
