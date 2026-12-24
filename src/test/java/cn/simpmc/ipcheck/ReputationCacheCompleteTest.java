package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpRequest;
import java.util.List;
import java.util.Optional;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.reputation.ReputationPolicy;
import cn.simpmc.ipcheck.reputation.ReputationProvider;
import cn.simpmc.ipcheck.reputation.ReputationResult;
import cn.simpmc.ipcheck.reputation.ReputationService;

/** Registration must wait until every enabled provider has answered for the IP. */
class ReputationCacheCompleteTest {
    private static final ReputationProvider STUB = new ReputationProvider() {
        @Override
        public String name() {
            return "stub";
        }

        @Override
        public HttpRequest request(String ip) {
            return null;
        }

        @Override
        public Optional<ReputationResult> parse(String ip, String payload) {
            return Optional.empty();
        }
    };

    @Test
    void withoutProvidersEverythingIsComplete() {
        ReputationService service = new ReputationService(Logger.getLogger("test"), null);
        assertTrue(service.hasCompleteCache("203.0.113.9"));
    }

    @Test
    void aConfiguredProviderWithoutACachedAnswerIsIncomplete() {
        ReputationService service = new ReputationService(Logger.getLogger("test"), null);
        service.apply(new ReputationService.Config(List.of(STUB), ReputationPolicy.none(),
                3600L, 0L, true));
        assertFalse(service.hasCompleteCache("203.0.113.9"));
    }
}
