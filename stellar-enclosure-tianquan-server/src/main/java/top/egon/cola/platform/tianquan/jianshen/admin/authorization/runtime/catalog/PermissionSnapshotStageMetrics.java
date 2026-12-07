package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/** Records fixed stages without passing request or authorization data to telemetry. */
@Slf4j
@Component("permissionSnapshotStageMetrics")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
class PermissionSnapshotStageMetrics {
    static final PermissionSnapshotStageMetrics DISABLED = new PermissionSnapshotStageMetrics(Optional.empty());

    private final Optional<MeterRegistry> registry;
    private final AtomicBoolean recordingFailureLogged = new AtomicBoolean();

    <T> T record(Stage stage, Supplier<T> action) {
        if (registry.isEmpty()) return action.get();
        long startedAt = System.nanoTime();
        boolean successful = false;
        try {
            T result = action.get();
            successful = true;
            return result;
        } finally {
            try {
                Timer.builder("stellar.rbac3.authorization.snapshot.stage")
                        .tags("stage", stage.label, "outcome", successful ? "success" : "failure")
                        .register(registry.orElseThrow())
                        .record(System.nanoTime() - startedAt, TimeUnit.NANOSECONDS);
            } catch (RuntimeException unavailable) {
                if (recordingFailureLogged.compareAndSet(false, true)) {
                    log.warn("Authorization snapshot timing is unavailable");
                }
            }
        }
    }

    enum Stage {
        CATALOG_ELIGIBILITY("catalog_eligibility"),
        ACTIVATION_FACTS("activation_facts"),
        PUBLISH("publish");

        private final String label;

        Stage(String label) {
            this.label = label;
        }
    }
}
