package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.LinkedHashSet;
import java.util.Set;

/** Coalesces permission mutations into one invalidation per tenant on commit. */
@Component
public class TenantPermissionInvalidation {
    private final ObjectProvider<PermissionRuntimeSnapshotRepository> snapshots;

    public TenantPermissionInvalidation(ObjectProvider<PermissionRuntimeSnapshotRepository> snapshots) {
        this.snapshots = snapshots;
    }

    public void afterCommit(long tenantId) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()
                || !TransactionSynchronizationManager.isActualTransactionActive()) return;

        for (TransactionSynchronization synchronization : TransactionSynchronizationManager.getSynchronizations()) {
            if (synchronization instanceof Invalidation pending) {
                pending.tenants.add(tenantId);
                return;
            }
        }
        var pending = new Invalidation();
        pending.tenants.add(tenantId);
        TransactionSynchronizationManager.registerSynchronization(pending);
    }

    private final class Invalidation implements TransactionSynchronization {
        private final Set<Long> tenants = new LinkedHashSet<>();

        @Override
        public void afterCommit() {
            PermissionRuntimeSnapshotRepository repository = snapshots.getIfAvailable();
            if (repository != null) tenants.forEach(tenant -> repository.invalidateTenant(tenant.toString()));
        }
    }
}
