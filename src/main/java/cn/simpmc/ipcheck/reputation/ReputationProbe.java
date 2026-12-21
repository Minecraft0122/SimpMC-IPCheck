package cn.simpmc.ipcheck.reputation;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * One-shot fan-out query: every configured provider is asked in parallel, the
 * local cache is never read and no early stop is applied. The command surface
 * uses this to show the raw answer of each channel, including failures.
 */
public final class ReputationProbe {
    /** The answer of one channel; {@code error} is set when no verdict was obtained. */
    public record Outcome(String provider, ReputationResult result, String error) {
        public boolean success() {
            return result != null;
        }

        public static Outcome failed(String provider, String error) {
            return new Outcome(provider, null, error == null ? "无响应" : error);
        }
    }

    private final List<String> providers;
    private final long startedAt = System.currentTimeMillis();
    private final AtomicInteger completed = new AtomicInteger();
    private final CompletableFuture<List<Outcome>> future = new CompletableFuture<>();

    public ReputationProbe(List<String> providers) {
        this.providers = List.copyOf(providers);
    }

    public List<String> providers() {
        return providers;
    }

    public int total() {
        return providers.size();
    }

    public int completed() {
        return completed.get();
    }

    public boolean finished() {
        return future.isDone();
    }

    public long elapsedMillis() {
        return System.currentTimeMillis() - startedAt;
    }

    public CompletableFuture<List<Outcome>> result() {
        return future;
    }

    /** Called once per channel, after its outcome is known. Internal to the service. */
    public void markCompleted() {
        completed.incrementAndGet();
    }

    /** Publishes the final outcome list. Internal to the service. */
    public void complete(List<Outcome> outcomes) {
        future.complete(List.copyOf(outcomes));
    }
}
