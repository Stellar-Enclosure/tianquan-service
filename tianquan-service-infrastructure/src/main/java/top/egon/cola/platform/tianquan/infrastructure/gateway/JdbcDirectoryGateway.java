package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.auth.starter.InMemoryTianquanSessionStore;
import top.egon.cola.platform.tianquan.auth.starter.TianquanSessionStore;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanCompiledScopeVO;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeContext;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.directory.DirectoryPolicy;
import top.egon.cola.platform.tianquan.domain.gateway.DirectoryGateway;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.RbacGateway;
import top.egon.cola.platform.tianquan.domain.gateway.TenantBootstrapPublisher;
import top.egon.cola.platform.tianquan.domain.gateway.TenantGatewayRouteGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcDirectoryGateway implements DirectoryGateway {

    private static final Logger log = LoggerFactory.getLogger(JdbcDirectoryGateway.class);
    private static final java.util.regex.Pattern SUBDOMAIN_PATTERN = java.util.regex.Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final RbacGateway rbac;
    private final OperationLogGateway opLog;
    private final TenantGatewayRouteGateway routeGateway;
    private final TenantBootstrapPublisher bootstrapPublisher;
    private final boolean reconcileRoutesOnStartup;
    private final TianquanSessionStore sessionStore;

    public JdbcDirectoryGateway(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            RbacGateway rbac,
            OperationLogGateway opLog,
            TenantGatewayRouteGateway routeGateway,
            TenantBootstrapPublisher bootstrapPublisher,
            boolean reconcileRoutesOnStartup
    ) {
        this(jdbc, json, rbac, opLog, routeGateway, bootstrapPublisher, reconcileRoutesOnStartup, new InMemoryTianquanSessionStore());
    }

    @Autowired
    public JdbcDirectoryGateway(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            RbacGateway rbac,
            OperationLogGateway opLog,
            TenantGatewayRouteGateway routeGateway,
            TenantBootstrapPublisher bootstrapPublisher,
            @Value("${tianquan.gateway.reconcile-on-startup:true}") boolean reconcileRoutesOnStartup,
            TianquanSessionStore sessionStore
    ) {
        this.jdbc = jdbc;
        this.json = json;
        this.rbac = rbac;
        this.opLog = opLog;
        this.routeGateway = routeGateway;
        this.bootstrapPublisher = bootstrapPublisher;
        this.reconcileRoutesOnStartup = reconcileRoutesOnStartup;
        this.sessionStore = sessionStore;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void reconcileTenantRoutesOnStartup() {
        if (!reconcileRoutesOnStartup || !routeGateway.isEnabled()) {
            return;
        }
        reconcileActiveTenantRoutes();
    }

    int reconcileActiveTenantRoutes() {
        List<Map<String, Object>> tenants = jdbc.queryForList(
                "SELECT id, code, subdomain, domain, status FROM tq_tenant WHERE deleted = FALSE AND UPPER(status) = 'ACTIVE' ORDER BY id");
        if (tenants.isEmpty()) {
            return 0;
        }
        Map<Long, List<Map<String, Object>>> subsByTenant = loadTenantSubscriptionsMap(null);
        int syncedCount = 0;
        int failedCount = 0;
        int skippedCount = 0;
        for (Map<String, Object> t : tenants) {
            long id = ((Number) t.get("id")).longValue();
            String code = str(t.get("code"));
            try {
                String subdomain = str(t.get("subdomain"));
                if (subdomain.isEmpty()) {
                    subdomain = extractSubdomainFromDomain(str(t.get("domain")));
                    if (!subdomain.isEmpty()) {
                        jdbc.update("UPDATE tq_tenant SET subdomain = ?, domain = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                                subdomain, routeGateway.buildDomain(subdomain), id);
                    }
                }
                if (subdomain.isEmpty()) {
                    skippedCount++;
                    continue;
                }
                List<String> effectiveApps = extractEffectiveApps(subsByTenant.getOrDefault(id, List.of()));
                TenantGatewayRouteGateway.RouteSyncResult res = applyRouteSync(id, code, subdomain, str(t.get("status")), effectiveApps);
                if ("FAILED".equalsIgnoreCase(res.status())) {
                    failedCount++;
                    log.warn("Startup Cilium route reconcile failed for tenant={} (id={}): {}", code, id, res.message());
                } else {
                    syncedCount++;
                }
            } catch (Exception ex) {
                failedCount++;
                log.warn("Startup Cilium route reconcile error for tenant={} (id={}): {}", code, id, ex.getMessage());
            }
        }
        log.info("Reconciled active tenant Cilium Gateway routes on startup: total={}, synced={}, failed={}, skipped={}",
                tenants.size(), syncedCount, failedCount, skippedCount);
        return syncedCount;
    }

    @Override
    public Map<String, Object> getTenantGatewayMeta(ActorContext actor) {
        actor.requireSuperAdmin();
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("enabled", routeGateway.isEnabled());
        meta.put("namespace", routeGateway.namespace());
        meta.put("gatewayName", routeGateway.gatewayName());
        meta.put("baseDomain", routeGateway.baseDomain());
        meta.put("rabbitmqEnabled", bootstrapPublisher.isEnabled());
        meta.put("bootstrapExchange", bootstrapPublisher.exchangeName());
        return meta;
    }

    @Override
    public List<Map<String, Object>> listTenants(ActorContext actor, String name, String code, String status) {
        actor.requireSuperAdmin();
        Map<Long, List<Map<String, Object>>> adminsByTenant = loadAllTenantAdminsMap();
        Map<Long, List<Map<String, Object>>> subsByTenant = loadTenantSubscriptionsMap(null);
        Map<Long, Map<String, Object>> latestBootstrapByTenant = loadLatestBootstrapMap(null);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT id, code, name, subdomain, domain, subscribed_apps, contact_name, contact_phone, status, route_sync_status, route_sync_message, route_synced_at, note FROM tq_tenant WHERE deleted = FALSE ORDER BY id")) {
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) continue;
            long tid = ((Number) r.get("id")).longValue();
            out.add(toTenantMap(
                    r,
                    adminsByTenant.getOrDefault(tid, List.of()),
                    subsByTenant.getOrDefault(tid, List.of()),
                    latestBootstrapByTenant.get(tid)
            ));
        }
        return out;
    }

    @Override
    public Map<String, Object> createTenant(ActorContext actor, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "租户编码不能为空").toLowerCase(Locale.ROOT);
        String name = requireText(body, "name", "租户名称不能为空");
        String subdomain = normalizeAndValidateSubdomain(str(body.get("subdomain")), str(body.get("domain")), null);
        String domain = subdomain.isEmpty() ? str(body.get("domain")).toLowerCase(Locale.ROOT) : routeGateway.buildDomain(subdomain);
        String tenantStatus = strOrDefault(body.get("status"), "ACTIVE");
        Map<String, AppSubscriptionSpec> desired = resolveDesiredSubscriptions(body, Map.of());
        List<String> configuredApps = new ArrayList<>(desired.keySet());
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_tenant (code, name, subdomain, domain, subscribed_apps, contact_name, contact_phone, status, note, create_user, update_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                code, name, subdomain, domain, json.toJson(configuredApps, "[\"tianquan\"]"),
                str(body.get("contactName")), str(body.get("contactPhone")),
                tenantStatus, str(body.get("note")), actor.userId(), actor.userId());
        applySubscriptionDiff(actor, id, Map.of(), desired);
        jdbc.update("INSERT INTO tq_region_level (tenant_id, level_no, level_name) VALUES (?, 1, '省 / 直辖市'), (?, 2, '地级市'), (?, 3, '区 / 县')", id, id, id);
        jdbc.update("INSERT INTO tq_emp_no_rule (tenant_id, prefix, date_format, seq_length, next_seq) VALUES (?, ?, 'YYYY', 4, 1)",
                id, code.toUpperCase(Locale.ROOT).substring(0, Math.min(4, code.length())));
        if (body.containsKey("adminUserIds") || body.get("newAdmin") instanceof Map<?, ?>) {
            Map<String, Object> bindReq = new LinkedHashMap<>();
            bindReq.put("userIds", body.get("adminUserIds"));
            bindReq.put("newAdmin", body.get("newAdmin"));
            bindTenantAdminsInternal(actor, id, code, name, bindReq, false);
        }
        List<Map<String, Object>> subs = loadTenantSubscriptionsMap(id).getOrDefault(id, List.of());
        List<String> effectiveApps = extractEffectiveApps(subs);
        TenantGatewayRouteGateway.RouteSyncResult syncRes = applyRouteSync(id, code, subdomain, tenantStatus, effectiveApps);
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_CREATE", "SUCCESS",
                Map.of("tenantId", id, "code", code, "name", name, "subdomain", subdomain, "domain", domain,
                        "subscribedApps", effectiveApps, "configuredApps", configuredApps, "routeSyncStatus", syncRes.status()));
        return loadTenantById(id);
    }

    @Override
    public Map<String, Object> updateTenant(ActorContext actor, long id, Map<String, Object> body) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> existingRows = jdbc.queryForList(
                "SELECT id, code, subdomain, domain, subscribed_apps FROM tq_tenant WHERE id = ? AND deleted = FALSE", id);
        if (existingRows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        Map<String, Object> existing = existingRows.getFirst();
        String code = str(existing.get("code"));
        String name = requireText(body, "name", "租户名称不能为空");
        String rawSub = body.containsKey("subdomain") ? str(body.get("subdomain")) : str(existing.get("subdomain"));
        String rawDomain = body.containsKey("domain") ? str(body.get("domain")) : str(existing.get("domain"));
        String subdomain = normalizeAndValidateSubdomain(rawSub, rawDomain, id);
        String domain = subdomain.isEmpty() ? rawDomain.toLowerCase(Locale.ROOT) : routeGateway.buildDomain(subdomain);
        String tenantStatus = strOrDefault(body.get("status"), "ACTIVE");
        if ("control".equalsIgnoreCase(code) && !"ACTIVE".equalsIgnoreCase(tenantStatus)) {
            throw TianquanBizException.badRequest("平台总控租户 control 不允许停用");
        }
        jdbc.update("UPDATE tq_tenant SET name = ?, subdomain = ?, domain = ?, contact_name = ?, contact_phone = ?, status = ?, note = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                name, subdomain, domain, str(body.get("contactName")), str(body.get("contactPhone")),
                tenantStatus, str(body.get("note")), actor.userId(), id);
        List<String> effectiveApps = extractEffectiveApps(loadTenantSubscriptionsMap(id).getOrDefault(id, List.of()));
        TenantGatewayRouteGateway.RouteSyncResult syncRes = applyRouteSync(id, code, subdomain, tenantStatus, effectiveApps);
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_UPDATE", "SUCCESS",
                Map.of("tenantId", id, "name", name, "subdomain", subdomain, "domain", domain,
                        "status", tenantStatus, "routeSyncStatus", syncRes.status()));
        return loadTenantById(id);
    }

    @Override
    public Map<String, Object> updateTenantApps(ActorContext actor, long id, Map<String, Object> body) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> existingRows = jdbc.queryForList(
                "SELECT id, code, subdomain, status FROM tq_tenant WHERE id = ? AND deleted = FALSE", id);
        if (existingRows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        Map<String, Object> existing = existingRows.getFirst();

        Map<String, AppSubscriptionSpec> currentSpecs = loadExistingSubscriptionSpecs(id);
        Map<String, AppSubscriptionSpec> desired = resolveDesiredSubscriptions(body == null ? Map.of() : body, currentSpecs);
        boolean anyRemoved = applySubscriptionDiff(actor, id, currentSpecs, desired);

        List<String> configuredApps = new ArrayList<>(desired.keySet());
        jdbc.update("UPDATE tq_tenant SET subscribed_apps = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                json.toJson(configuredApps, "[\"tianquan\"]"), actor.userId(), id);

        List<String> cascaded = anyRemoved ? rbac.cascadePruneTenant(id) : List.of();
        List<Map<String, Object>> subs = loadTenantSubscriptionsMap(id).getOrDefault(id, List.of());
        List<String> effectiveApps = extractEffectiveApps(subs);
        TenantGatewayRouteGateway.RouteSyncResult syncRes = applyRouteSync(
                id, str(existing.get("code")), str(existing.get("subdomain")), str(existing.get("status")), effectiveApps);

        Map<String, Object> logSummary = new LinkedHashMap<>();
        logSummary.put("tenantId", id);
        logSummary.put("subscribedApps", effectiveApps);
        logSummary.put("configuredApps", configuredApps);
        logSummary.put("appSubscriptions", subs);
        logSummary.put("cascadedRoles", cascaded);
        logSummary.put("routeSyncStatus", syncRes.status());
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_SUBSCRIPTION_UPDATE", "SUCCESS", logSummary);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("tenantId", id);
        result.put("subscribedApps", effectiveApps);
        result.put("configuredApps", configuredApps);
        result.put("appSubscriptions", subs);
        result.put("cascadedRoles", cascaded);
        result.put("routeSyncStatus", syncRes.status());
        result.put("routeSyncMessage", syncRes.message());
        return result;
    }

    @Override
    public Map<String, Object> bindTenantAdmins(ActorContext actor, long id, Map<String, Object> body) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, code, name FROM tq_tenant WHERE id = ? AND deleted = FALSE", id);
        if (rows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        Map<String, Object> t = rows.getFirst();
        bindTenantAdminsInternal(actor, id, str(t.get("code")), str(t.get("name")), body == null ? Map.of() : body, true);
        return loadTenantById(id);
    }

    @SuppressWarnings("unchecked")
    private void bindTenantAdminsInternal(ActorContext actor, long tenantId, String tenantCode, String tenantName,
                                          Map<String, Object> body, boolean writeOpLog) {
        Set<Long> targetUserIds = new LinkedHashSet<>(toLongList(body.get("userIds")));
        Long newlyCreatedUserId = null;

        if (body.get("newAdmin") instanceof Map<?, ?> rawNew) {
            Map<String, Object> newAdmin = (Map<String, Object>) rawNew;
            String username = str(newAdmin.get("username"));
            if (!username.isEmpty()) {
                Integer dup = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tq_user WHERE deleted = FALSE AND LOWER(username) = LOWER(?)",
                        Integer.class, username);
                if (dup != null && dup > 0) {
                    throw TianquanBizException.conflict("登录账号已存在: " + username);
                }
                String password = requireText(newAdmin, "password", "新建管理员初始密码不能为空");
                String realName = strOrDefault(newAdmin.get("realName"), username);
                newlyCreatedUserId = insertReturningId(jdbc,
                        "INSERT INTO tq_user (username, password_hash, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards, status, create_user, update_user) VALUES (?, ?, ?, '', 'UNDISCLOSED', '', ?, ?, '[]', '[]', 'ACTIVE', ?, ?)",
                        username, "{noop}" + password, realName,
                        str(newAdmin.get("email")), str(newAdmin.get("mobile")),
                        actor.userId(), actor.userId());
                targetUserIds.add(newlyCreatedUserId);
                opLog.record(actor, "IAM_USER", "tianquan", "USER_CREATE", "SUCCESS",
                        Map.of("userId", newlyCreatedUserId, "username", username, "realName", realName, "forTenant", tenantCode));
            }
        }

        Map<Long, Map<String, Object>> validatedUsers = new LinkedHashMap<>();
        for (Long uid : targetUserIds) {
            List<Map<String, Object>> uRows = jdbc.queryForList(
                    "SELECT id, username, real_name, status FROM tq_user WHERE id = ? AND deleted = FALSE", uid);
            if (uRows.isEmpty()) {
                throw TianquanBizException.badRequest("用户不存在: " + uid);
            }
            Map<String, Object> u = uRows.getFirst();
            if (!"ACTIVE".equalsIgnoreCase(str(u.get("status")))) {
                throw TianquanBizException.badRequest("用户账号已停用，请先启用: " + u.get("username"));
            }
            validatedUsers.put(uid, u);
        }

        long tenantAdminRoleId = resolveTenantAdminRoleId();

        // Remove previous TENANT_ADMIN bindings for users not in targetUserIds (never touches SYSTEM_SUPER_ADMIN)
        List<Map<String, Object>> currentBindings = jdbc.queryForList(
                "SELECT sr.id AS sr_id, s.user_id FROM tq_staff_role sr JOIN tq_staff s ON s.id = sr.staff_id WHERE sr.tenant_id = ? AND sr.role_id = ?",
                tenantId, tenantAdminRoleId);
        for (Map<String, Object> cb : currentBindings) {
            Long uid = toLong(cb.get("user_id"));
            if (uid == null || !targetUserIds.contains(uid)) {
                jdbc.update("DELETE FROM tq_staff_role WHERE id = ?", cb.get("sr_id"));
            }
        }

        if (!validatedUsers.isEmpty()) {
            long[] orgAndDept = ensureTenantDefaultOrgAndDept(tenantId, tenantCode, tenantName, actor.userId());
            long defaultOrgId = orgAndDept[0];
            long defaultDeptId = orgAndDept[1];

            for (Map.Entry<Long, Map<String, Object>> entry : validatedUsers.entrySet()) {
                long uid = entry.getKey();
                Map<String, Object> u = entry.getValue();
                List<Map<String, Object>> existingStaff = jdbc.queryForList(
                        "SELECT id, status FROM tq_staff WHERE tenant_id = ? AND user_id = ? AND deleted = FALSE ORDER BY id LIMIT 1",
                        tenantId, uid);
                long staffId;
                if (!existingStaff.isEmpty()) {
                    staffId = ((Number) existingStaff.getFirst().get("id")).longValue();
                    if (!"ACTIVE".equalsIgnoreCase(str(existingStaff.getFirst().get("status")))) {
                        jdbc.update("UPDATE tq_staff SET status = 'ACTIVE', leave_date = '', update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                                actor.userId(), staffId);
                    }
                } else {
                    String empNo = allocateNextEmpNo(tenantId);
                    staffId = insertReturningId(jdbc,
                            "INSERT INTO tq_staff (tenant_id, user_id, emp_no, name, org_id, dept_id, extra_dept_ids, position_id, extra_position_ids, hire_date, leave_date, bio, work_experiences, education_experiences, resumes, status, create_user, update_user) "
                                    + "VALUES (?, ?, ?, ?, ?, ?, '[]', NULL, '[]', ?, '', '租户管理员', '[]', '[]', '[]', 'ACTIVE', ?, ?)",
                            tenantId, uid, empNo, strOrDefault(u.get("real_name"), str(u.get("username"))),
                            defaultOrgId, defaultDeptId, LocalDate.now().toString(), actor.userId(), actor.userId());
                }

                Integer hasRole = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tq_staff_role WHERE tenant_id = ? AND staff_id = ? AND role_id = ?",
                        Integer.class, tenantId, staffId, tenantAdminRoleId);
                if (hasRole == null || hasRole == 0) {
                    jdbc.update("INSERT INTO tq_staff_role (tenant_id, staff_id, role_id) VALUES (?, ?, ?)",
                            tenantId, staffId, tenantAdminRoleId);
                }
            }
        }

        if (writeOpLog) {
            List<String> usernames = validatedUsers.values().stream().map(u -> str(u.get("username"))).toList();
            Map<String, Object> summary = new LinkedHashMap<>();
            summary.put("tenantId", tenantId);
            summary.put("tenantCode", tenantCode);
            summary.put("adminUserIds", new ArrayList<>(targetUserIds));
            summary.put("adminUsernames", usernames);
            if (newlyCreatedUserId != null) {
                summary.put("createdUserId", newlyCreatedUserId);
            }
            opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_BIND_ADMINS", "SUCCESS", summary);
        }

        // Automatically broadcast tenant data-initialization event when tenant admin(s) are bound
        if (!validatedUsers.isEmpty()) {
            publishAndRecordTenantBootstrap(actor, tenantId, "BIND_ADMIN");
        }
    }

    @Override
    public Map<String, Object> triggerTenantBootstrap(ActorContext actor, long id) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id FROM tq_tenant WHERE id = ? AND deleted = FALSE", id);
        if (rows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        publishAndRecordTenantBootstrap(actor, id, "MANUAL_RETRY");
        return loadTenantById(id);
    }

    @Override
    public List<Map<String, Object>> listTenantBootstrapEvents(ActorContext actor, long id) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, event_id, tenant_id, tenant_code, tenant_name, trigger_source, exchange_name, "
                        + "subscribed_apps, admin_users, payload, publish_status, publish_message, published_at, create_time "
                        + "FROM tq_tenant_bootstrap_event WHERE tenant_id = ? ORDER BY id DESC LIMIT 30",
                id);
        List<Map<String, Object>> out = new ArrayList<>(rows.size());
        for (Map<String, Object> r : rows) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", r.get("id"));
            item.put("eventId", str(r.get("event_id")));
            item.put("tenantId", r.get("tenant_id"));
            item.put("tenantCode", str(r.get("tenant_code")));
            item.put("tenantName", str(r.get("tenant_name")));
            item.put("triggerSource", str(r.get("trigger_source")));
            item.put("exchangeName", str(r.get("exchange_name")));
            item.put("subscribedApps", json.parseStringList(r.get("subscribed_apps")));
            item.put("adminUsers", json.parseMapList(r.get("admin_users")));
            item.put("payload", json.parseMap(json.extractRawJson(r.get("payload"), "{}")));
            item.put("publishStatus", str(r.get("publish_status")));
            item.put("publishMessage", str(r.get("publish_message")));
            item.put("publishedAt", isoUtc(r.get("published_at")));
            item.put("createdAt", isoUtc(r.get("create_time")));
            out.add(item);
        }
        return out;
    }

    private void publishAndRecordTenantBootstrap(ActorContext actor, long tenantId, String triggerSource) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, code, name, subdomain, domain, status FROM tq_tenant WHERE id = ? AND deleted = FALSE",
                tenantId);
        if (rows.isEmpty()) return;
        Map<String, Object> t = rows.getFirst();
        String tenantCode = str(t.get("code"));
        String tenantName = str(t.get("name"));

        List<Map<String, Object>> subs = loadTenantSubscriptionsMap(tenantId).getOrDefault(tenantId, List.of());
        List<String> effectiveApps = extractEffectiveApps(subs);
        List<Map<String, Object>> admins = loadAllTenantAdminsMap().getOrDefault(tenantId, List.of());

        String eventId = "tboot-" + UUID.randomUUID().toString().replace("-", "");
        Instant now = Instant.now();

        Map<String, Object> tenantInfo = new LinkedHashMap<>();
        tenantInfo.put("tenantId", tenantId);
        tenantInfo.put("tenantCode", tenantCode);
        tenantInfo.put("tenantName", tenantName);
        tenantInfo.put("subdomain", str(t.get("subdomain")));
        tenantInfo.put("domain", str(t.get("domain")));
        tenantInfo.put("status", str(t.get("status")));

        Map<String, Object> operatorInfo = new LinkedHashMap<>();
        operatorInfo.put("userId", actor.userId());
        operatorInfo.put("username", actor.username());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("eventId", eventId);
        payload.put("eventType", "stellar.tenant.bootstrap.requested.v1");
        payload.put("occurredAt", now.toString());
        payload.put("triggerSource", triggerSource);
        payload.put("tenant", tenantInfo);
        payload.put("subscribedApps", effectiveApps);
        payload.put("appSubscriptions", subs);
        payload.put("adminUsers", admins);
        payload.put("operator", operatorInfo);

        TenantBootstrapPublisher.PublishReceipt receipt = bootstrapPublisher.publish(eventId, payload);
        Timestamp publishedTs = ("PUBLISHED".equals(receipt.status()) || "SKIPPED".equals(receipt.status()))
                ? Timestamp.from(Instant.now())
                : null;

        insertReturningId(jdbc,
                "INSERT INTO tq_tenant_bootstrap_event (event_id, tenant_id, tenant_code, tenant_name, trigger_source, exchange_name, subscribed_apps, admin_users, payload, publish_status, publish_message, published_at, create_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                eventId, tenantId, tenantCode, tenantName, triggerSource, receipt.exchangeName(),
                json.toJson(effectiveApps, "[]"),
                json.toJson(admins, "[]"),
                json.toJson(payload, "{}"),
                receipt.status(),
                receipt.message(),
                publishedTs,
                actor.userId());

        opLog.record(
                actor,
                "IAM_TENANT",
                "tianquan",
                "TENANT_BOOTSTRAP_BROADCAST",
                "FAILED".equals(receipt.status()) ? "FAIL" : "SUCCESS",
                Map.of(
                        "tenantId", tenantId,
                        "tenantCode", tenantCode,
                        "eventId", eventId,
                        "triggerSource", triggerSource,
                        "exchangeName", receipt.exchangeName(),
                        "publishStatus", receipt.status(),
                        "publishMessage", receipt.message()
                )
        );
    }

    private Map<Long, Map<String, Object>> loadLatestBootstrapMap(Long onlyTenantId) {
        Map<Long, Map<String, Object>> out = new LinkedHashMap<>();
        String sql = "SELECT id, event_id, tenant_id, trigger_source, exchange_name, publish_status, publish_message, published_at, create_time "
                + "FROM tq_tenant_bootstrap_event "
                + (onlyTenantId != null ? "WHERE tenant_id = ? " : "")
                + "ORDER BY id DESC";
        List<Map<String, Object>> rows = onlyTenantId != null
                ? jdbc.queryForList(sql, onlyTenantId)
                : jdbc.queryForList(sql);
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            if (!out.containsKey(tid)) {
                out.put(tid, r);
            }
        }
        return out;
    }

    private long resolveTenantAdminRoleId() {
        List<Map<String, Object>> roles = jdbc.queryForList(
                "SELECT id FROM tq_role WHERE deleted = FALSE AND code = 'TENANT_ADMIN' ORDER BY id LIMIT 1");
        if (roles.isEmpty()) {
            throw TianquanBizException.notFound("系统预置租户管理员角色 TENANT_ADMIN 不存在");
        }
        return ((Number) roles.getFirst().get("id")).longValue();
    }

    private long[] ensureTenantDefaultOrgAndDept(long tenantId, String tenantCode, String tenantName, Long actorUserId) {
        String codePrefix = tenantCode.toUpperCase(java.util.Locale.ROOT);
        List<Map<String, Object>> orgs = jdbc.queryForList(
                "SELECT id FROM tq_org WHERE tenant_id = ? AND deleted = FALSE AND status = 'ACTIVE' ORDER BY id LIMIT 1",
                tenantId);
        long orgId;
        if (!orgs.isEmpty()) {
            orgId = ((Number) orgs.getFirst().get("id")).longValue();
        } else {
            orgId = insertReturningId(jdbc,
                    "INSERT INTO tq_org (tenant_id, parent_id, region_id, code, name, legal_rep, credit_code, contact_name, contact_phone, address, status, create_user, update_user) VALUES (?, NULL, NULL, ?, ?, '', '', '', '', '', 'ACTIVE', ?, ?)",
                    tenantId, codePrefix + "-HQ", tenantName + "总部", actorUserId, actorUserId);
        }

        List<Map<String, Object>> depts = jdbc.queryForList(
                "SELECT id FROM tq_dept WHERE tenant_id = ? AND org_id = ? AND deleted = FALSE AND status = 'ACTIVE' ORDER BY id LIMIT 1",
                tenantId, orgId);
        long deptId;
        if (!depts.isEmpty()) {
            deptId = ((Number) depts.getFirst().get("id")).longValue();
        } else {
            deptId = insertReturningId(jdbc,
                    "INSERT INTO tq_dept (tenant_id, org_id, parent_id, code, name, manager_staff_id, status, create_user, update_user) VALUES (?, ?, NULL, ?, '综合管理部', NULL, 'ACTIVE', ?, ?)",
                    tenantId, orgId, codePrefix + "-ADMIN", actorUserId, actorUserId);
        }
        return new long[]{orgId, deptId};
    }

    private Map<Long, List<Map<String, Object>>> loadAllTenantAdminsMap() {
        Map<Long, Map<Long, Map<String, Object>>> grouped = new LinkedHashMap<>();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT sr.tenant_id, u.id AS user_id, s.id AS staff_id, u.username, u.real_name, u.mobile, u.email, r.code AS role_code, r.name AS role_name "
                        + "FROM tq_staff_role sr "
                        + "JOIN tq_staff s ON s.id = sr.staff_id AND s.deleted = FALSE AND s.status = 'ACTIVE' "
                        + "JOIN tq_user u ON u.id = s.user_id AND u.deleted = FALSE "
                        + "JOIN tq_role r ON r.id = sr.role_id AND r.deleted = FALSE "
                        + "WHERE r.code IN ('TENANT_ADMIN', 'SYSTEM_SUPER_ADMIN') "
                        + "ORDER BY sr.tenant_id, CASE WHEN r.code = 'SYSTEM_SUPER_ADMIN' THEN 0 ELSE 1 END, u.id");
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            long uid = ((Number) r.get("user_id")).longValue();
            Map<Long, Map<String, Object>> byUser = grouped.computeIfAbsent(tid, k -> new LinkedHashMap<>());
            if (!byUser.containsKey(uid)) {
                String roleCode = str(r.get("role_code"));
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("userId", uid);
                item.put("staffId", ((Number) r.get("staff_id")).longValue());
                item.put("username", str(r.get("username")));
                item.put("realName", str(r.get("real_name")));
                item.put("mobile", str(r.get("mobile")));
                item.put("email", str(r.get("email")));
                item.put("roleCode", roleCode);
                item.put("roleName", str(r.get("role_name")));
                item.put("superAdmin", "SYSTEM_SUPER_ADMIN".equals(roleCode));
                byUser.put(uid, item);
            }
        }
        Map<Long, List<Map<String, Object>>> result = new LinkedHashMap<>();
        for (Map.Entry<Long, Map<Long, Map<String, Object>>> e : grouped.entrySet()) {
            result.put(e.getKey(), new ArrayList<>(e.getValue().values()));
        }
        return result;
    }

    @Override
    public Map<String, Object> syncTenantRoutes(ActorContext actor, long id) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, code, subdomain, domain, status, subscribed_apps FROM tq_tenant WHERE id = ? AND deleted = FALSE", id);
        if (rows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        Map<String, Object> t = rows.getFirst();
        String code = str(t.get("code"));
        String subdomain = str(t.get("subdomain"));
        if (subdomain.isEmpty()) {
            subdomain = extractSubdomainFromDomain(str(t.get("domain")));
            if (!subdomain.isEmpty()) {
                jdbc.update("UPDATE tq_tenant SET subdomain = ?, domain = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                        subdomain, routeGateway.buildDomain(subdomain), id);
            }
        }
        List<String> effectiveApps = extractEffectiveApps(loadTenantSubscriptionsMap(id).getOrDefault(id, List.of()));
        TenantGatewayRouteGateway.RouteSyncResult res = applyRouteSync(id, code, subdomain, str(t.get("status")), effectiveApps);
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_ROUTE_SYNC", "FAILED".equals(res.status()) ? "FAIL" : "SUCCESS",
                Map.of("tenantId", id, "code", code, "subdomain", subdomain, "domain", res.domain(),
                        "routeSyncStatus", res.status(), "routes", res.routes(), "message", res.message()));
        Map<String, Object> out = loadTenantById(id);
        out.put("routes", res.routes());
        return out;
    }

    @Override
    public void deleteTenant(ActorContext actor, long id) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT id, code, name FROM tq_tenant WHERE id = ? AND deleted = FALSE", id);
        if (rows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        String code = str(rows.getFirst().get("code"));
        if ("control".equalsIgnoreCase(code)) {
            throw TianquanBizException.badRequest("平台总控租户 control 不允许删除");
        }
        TenantGatewayRouteGateway.RouteSyncResult res = routeGateway.deleteTenantRoutes(code);
        jdbc.update("UPDATE tq_tenant SET deleted = TRUE, status = 'DISABLED', route_sync_status = ?, route_sync_message = ?, route_synced_at = CURRENT_TIMESTAMP, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                res.status(), res.message(), actor.userId(), id);
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_DELETE", "SUCCESS",
                Map.of("tenantId", id, "code", code, "routeSyncStatus", res.status()));
    }

    private TenantGatewayRouteGateway.RouteSyncResult applyRouteSync(long tenantId, String code, String subdomain, String status, List<String> apps) {
        TenantGatewayRouteGateway.RouteSyncResult res = routeGateway.syncTenantRoutes(code, subdomain, status, apps);
        jdbc.update("UPDATE tq_tenant SET route_sync_status = ?, route_sync_message = ?, route_synced_at = CURRENT_TIMESTAMP WHERE id = ?",
                res.status(), res.message(), tenantId);
        return res;
    }

    private String normalizeAndValidateSubdomain(String rawSubdomain, String rawDomain, Long excludeId) {
        String sub = rawSubdomain == null ? "" : rawSubdomain.trim().toLowerCase(java.util.Locale.ROOT);
        if (sub.isEmpty() && rawDomain != null && !rawDomain.isBlank()) {
            sub = extractSubdomainFromDomain(rawDomain);
        }
        if (sub.isEmpty()) {
            return "";
        }
        String suffix = "." + routeGateway.baseDomain();
        if (sub.endsWith(suffix)) {
            sub = sub.substring(0, sub.length() - suffix.length());
        }
        if (!SUBDOMAIN_PATTERN.matcher(sub).matches()) {
            throw TianquanBizException.badRequest("子域名格式无效：仅支持小写字母、数字和中划线，且不能以中划线开头或结尾（长度 1-63）");
        }
        Integer dup = excludeId == null
                ? jdbc.queryForObject("SELECT COUNT(*) FROM tq_tenant WHERE deleted = FALSE AND LOWER(subdomain) = ?", Integer.class, sub)
                : jdbc.queryForObject("SELECT COUNT(*) FROM tq_tenant WHERE deleted = FALSE AND LOWER(subdomain) = ? AND id <> ?", Integer.class, sub, excludeId);
        if (dup != null && dup > 0) {
            throw TianquanBizException.badRequest("子域名已被其他租户占用: " + sub);
        }
        return sub;
    }

    private String extractSubdomainFromDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) return "";
        String d = rawDomain.trim().toLowerCase(java.util.Locale.ROOT);
        String suffix = "." + routeGateway.baseDomain();
        if (d.endsWith(suffix) && d.length() > suffix.length()) {
            return d.substring(0, d.length() - suffix.length());
        }
        return "";
    }

    private record AppSubscriptionSpec(Instant effectiveFrom, Instant effectiveTo) {}

    private Map<String, AppSubscriptionSpec> loadExistingSubscriptionSpecs(long tenantId) {
        Map<String, AppSubscriptionSpec> out = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT app_code, effective_from, effective_to FROM tq_tenant_app_subscription WHERE tenant_id = ? ORDER BY id",
                tenantId)) {
            String code = str(r.get("app_code")).toLowerCase(Locale.ROOT);
            Instant from = toInstantOrNull(r.get("effective_from"));
            Instant to = toInstantOrNull(r.get("effective_to"));
            out.put(code, new AppSubscriptionSpec(from != null ? from : Instant.now(), to));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private Map<String, AppSubscriptionSpec> resolveDesiredSubscriptions(
            Map<String, Object> body,
            Map<String, AppSubscriptionSpec> existingMap
    ) {
        Set<String> validCatalogCodes = new LinkedHashSet<>(
                jdbc.queryForList("SELECT LOWER(app_code) FROM tq_app ORDER BY sort_order, app_code", String.class));
        Instant nowSec = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Map<String, AppSubscriptionSpec> desired = new LinkedHashMap<>();

        Object rawSubs = body.containsKey("appSubscriptions") ? body.get("appSubscriptions") : body.get("subscriptions");
        if (rawSubs instanceof List<?> subList) {
            for (Object item : subList) {
                if (!(item instanceof Map<?, ?> rawMap)) continue;
                Map<String, Object> m = (Map<String, Object>) rawMap;
                String appCode = str(m.get("appCode")).toLowerCase(Locale.ROOT);
                if (appCode.isEmpty()) continue;
                if (!validCatalogCodes.isEmpty() && !validCatalogCodes.contains(appCode)) {
                    throw TianquanBizException.badRequest("未知应用编码: " + appCode);
                }
                AppSubscriptionSpec prev = existingMap.get(appCode);
                Object rawFrom = m.get("effectiveFrom");
                Instant effFrom = (rawFrom == null || str(rawFrom).isEmpty())
                        ? (prev != null ? prev.effectiveFrom() : nowSec)
                        : toInstantOrNull(rawFrom);
                Object rawTo = m.get("effectiveTo");
                Instant effTo = (rawTo == null || str(rawTo).isEmpty()) ? null : toInstantOrNull(rawTo);
                if (effTo != null && !effTo.isAfter(effFrom)) {
                    throw TianquanBizException.badRequest("应用 [" + appCode + "] 的失效时间必须晚于生效时间");
                }
                desired.put(appCode, new AppSubscriptionSpec(effFrom, effTo));
            }
            if (!desired.containsKey("tianquan")) {
                throw TianquanBizException.badRequest("基础应用「天权 (tianquan)」默认必选开通，不可取消");
            }
            return desired;
        }

        List<String> legacyCodes = ensureTianquanIncluded(toStringList(body.get("subscribedApps")));
        for (String rawCode : legacyCodes) {
            String appCode = rawCode.toLowerCase(Locale.ROOT);
            if (!validCatalogCodes.isEmpty() && !validCatalogCodes.contains(appCode)) {
                throw TianquanBizException.badRequest("未知应用编码: " + appCode);
            }
            AppSubscriptionSpec prev = existingMap.get(appCode);
            desired.put(appCode, prev != null ? prev : new AppSubscriptionSpec(nowSec, null));
        }
        return desired;
    }

    private boolean applySubscriptionDiff(
            ActorContext actor,
            long tenantId,
            Map<String, AppSubscriptionSpec> existingMap,
            Map<String, AppSubscriptionSpec> desired
    ) {
        boolean anyRemoved = false;
        for (String oldCode : existingMap.keySet()) {
            if (!desired.containsKey(oldCode)) {
                jdbc.update("DELETE FROM tq_tenant_app_subscription WHERE tenant_id = ? AND app_code = ?", tenantId, oldCode);
                anyRemoved = true;
            }
        }
        for (Map.Entry<String, AppSubscriptionSpec> e : desired.entrySet()) {
            String appCode = e.getKey();
            AppSubscriptionSpec spec = e.getValue();
            Timestamp tsFrom = Timestamp.from(spec.effectiveFrom());
            Timestamp tsTo = spec.effectiveTo() == null ? null : Timestamp.from(spec.effectiveTo());
            AppSubscriptionSpec prev = existingMap.get(appCode);
            if (prev == null) {
                jdbc.update("INSERT INTO tq_tenant_app_subscription (tenant_id, app_code, effective_from, effective_to, create_user, update_user, create_time, update_time) "
                                + "VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
                        tenantId, appCode, tsFrom, tsTo, actor.userId(), actor.userId());
            } else if (!sameSecond(prev.effectiveFrom(), spec.effectiveFrom()) || !sameSecond(prev.effectiveTo(), spec.effectiveTo())) {
                jdbc.update("UPDATE tq_tenant_app_subscription SET effective_from = ?, effective_to = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                                + "WHERE tenant_id = ? AND app_code = ?",
                        tsFrom, tsTo, actor.userId(), tenantId, appCode);
            }
        }
        return anyRemoved;
    }

    private boolean sameSecond(Instant a, Instant b) {
        if (a == null && b == null) return true;
        if (a == null || b == null) return false;
        return Objects.equals(a.truncatedTo(ChronoUnit.SECONDS), b.truncatedTo(ChronoUnit.SECONDS));
    }

    private Map<Long, List<Map<String, Object>>> loadTenantSubscriptionsMap(Long onlyTenantId) {
        Map<Long, List<Map<String, Object>>> result = new LinkedHashMap<>();
        String sql = "SELECT s.tenant_id, s.app_code, COALESCE(a.app_name, s.app_code) AS app_name, "
                + "s.effective_from, s.effective_to, s.create_time, s.update_time "
                + "FROM tq_tenant_app_subscription s "
                + "LEFT JOIN tq_app a ON a.app_code = s.app_code "
                + (onlyTenantId != null ? "WHERE s.tenant_id = ? " : "")
                + "ORDER BY s.tenant_id, COALESCE(a.sort_order, 999), s.app_code";
        List<Map<String, Object>> rows = onlyTenantId != null
                ? jdbc.queryForList(sql, onlyTenantId)
                : jdbc.queryForList(sql);
        Instant now = Instant.now();
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            Instant fromInst = toInstantOrNull(r.get("effective_from"));
            Instant toInst = toInstantOrNull(r.get("effective_to"));
            String validityStatus;
            if (fromInst != null && now.isBefore(fromInst)) {
                validityStatus = "PENDING";
            } else if (toInst != null && now.isAfter(toInst)) {
                validityStatus = "EXPIRED";
            } else {
                validityStatus = "ACTIVE";
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("appCode", str(r.get("app_code")));
            item.put("appName", str(r.get("app_name")));
            item.put("effectiveFrom", isoUtc(fromInst));
            item.put("effectiveTo", isoUtc(toInst));
            item.put("createdAt", isoUtc(r.get("create_time")));
            item.put("updatedAt", isoUtc(r.get("update_time")));
            item.put("validityStatus", validityStatus);
            result.computeIfAbsent(tid, k -> new ArrayList<>()).add(item);
        }
        return result;
    }

    private List<String> extractEffectiveApps(List<Map<String, Object>> subs) {
        List<String> active = new ArrayList<>();
        for (Map<String, Object> s : subs) {
            if ("ACTIVE".equals(s.get("validityStatus"))) {
                active.add(str(s.get("appCode")));
            }
        }
        return active;
    }

    private Map<String, Object> loadTenantById(long id) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, code, name, subdomain, domain, subscribed_apps, contact_name, contact_phone, status, route_sync_status, route_sync_message, route_synced_at, note FROM tq_tenant WHERE id = ?", id);
        if (rows.isEmpty()) throw TianquanBizException.notFound("租户不存在");
        List<Map<String, Object>> admins = loadAllTenantAdminsMap().getOrDefault(id, List.of());
        List<Map<String, Object>> subs = loadTenantSubscriptionsMap(id).getOrDefault(id, List.of());
        Map<String, Object> latestBoot = loadLatestBootstrapMap(id).get(id);
        return toTenantMap(rows.getFirst(), admins, subs, latestBoot);
    }

    private Map<String, Object> toTenantMap(
            Map<String, Object> r,
            List<Map<String, Object>> adminUsers,
            List<Map<String, Object>> appSubscriptions,
            Map<String, Object> latestBootstrap
    ) {
        List<Map<String, Object>> subs = appSubscriptions == null ? List.of() : appSubscriptions;
        List<String> effectiveApps = extractEffectiveApps(subs);
        List<String> configuredApps = subs.stream().map(s -> str(s.get("appCode"))).toList();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.get("id"));
        m.put("code", r.get("code"));
        m.put("name", r.get("name"));
        m.put("subdomain", r.get("subdomain"));
        m.put("domain", r.get("domain"));
        m.put("baseDomain", routeGateway.baseDomain());
        m.put("subscribedApps", effectiveApps);
        m.put("configuredApps", configuredApps);
        m.put("appSubscriptions", subs);
        m.put("adminUsers", adminUsers == null ? List.of() : adminUsers);
        m.put("contactName", r.get("contact_name"));
        m.put("contactPhone", r.get("contact_phone"));
        m.put("status", r.get("status"));
        m.put("routeSyncStatus", r.get("route_sync_status"));
        m.put("routeSyncMessage", r.get("route_sync_message"));
        m.put("routeSyncedAt", isoUtc(r.get("route_synced_at")));
        m.put("bootstrapStatus", latestBootstrap == null ? "NOT_TRIGGERED" : str(latestBootstrap.get("publish_status")));
        m.put("bootstrapEventId", latestBootstrap == null ? null : str(latestBootstrap.get("event_id")));
        m.put("bootstrapTriggerSource", latestBootstrap == null ? null : str(latestBootstrap.get("trigger_source")));
        m.put("bootstrapExchange", latestBootstrap == null ? bootstrapPublisher.exchangeName() : str(latestBootstrap.get("exchange_name")));
        m.put("bootstrapMessage", latestBootstrap == null ? "尚未触发租户数据初始化广播" : str(latestBootstrap.get("publish_message")));
        m.put("bootstrapAt", latestBootstrap == null ? null : isoUtc(latestBootstrap.get("published_at") != null ? latestBootstrap.get("published_at") : latestBootstrap.get("create_time")));
        m.put("note", r.get("note"));
        return m;
    }

    @Override
    public List<Map<String, Object>> listRegionLevels(ActorContext actor) {
        return jdbc.queryForList("SELECT id, level_no, level_name FROM tq_region_level WHERE tenant_id = ? ORDER BY level_no", actor.tenantId())
                .stream().map(r -> Map.<String, Object>of("id", r.get("id"), "levelNo", r.get("level_no"), "levelName", r.get("level_name"))).toList();
    }

    @Override
    public List<Map<String, Object>> saveRegionLevels(ActorContext actor, List<Map<String, Object>> levels) {
        if (levels == null || levels.isEmpty()) throw TianquanBizException.badRequest("至少需要配置 1 个监管区划层级");
        jdbc.update("DELETE FROM tq_region_level WHERE tenant_id = ?", actor.tenantId());
        int idx = 1;
        for (Map<String, Object> lvl : levels) {
            String name = requireText(lvl, "levelName", "层级名称不能为空");
            int no = lvl.get("levelNo") instanceof Number n ? n.intValue() : idx;
            jdbc.update("INSERT INTO tq_region_level (tenant_id, level_no, level_name) VALUES (?, ?, ?)", actor.tenantId(), no, name);
            idx++;
        }
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_LEVELS_UPDATE", "SUCCESS", Map.of("count", levels.size()));
        return listRegionLevels(actor);
    }

    @Override
    public List<Map<String, Object>> listRegions(ActorContext actor, String name, String code, Integer levelNo, String status) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT id, parent_id, code, name, level_no, sort_order, status FROM tq_region WHERE deleted = FALSE AND tenant_id = ? ORDER BY level_no, sort_order, id", actor.tenantId())) {
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) continue;
            if (levelNo != null && ((Number) r.get("level_no")).intValue() != levelNo) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id")); m.put("parentId", r.get("parent_id")); m.put("code", r.get("code"));
            m.put("name", r.get("name")); m.put("levelNo", r.get("level_no")); m.put("sortOrder", r.get("sort_order")); m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> createRegion(ActorContext actor, Map<String, Object> body) {
        String code = requireText(body, "code", "区划编码不能为空");
        String name = requireText(body, "name", "区划名称不能为空");
        Long parentId = toLong(body.get("parentId"));
        int levelNo = 1;
        if (parentId != null) {
            Integer parentLvl = jdbc.queryForObject("SELECT level_no FROM tq_region WHERE deleted = FALSE AND tenant_id = ? AND id = ?", Integer.class, actor.tenantId(), parentId);
            levelNo = (parentLvl == null ? 0 : parentLvl) + 1;
        }
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_region (tenant_id, parent_id, code, name, level_no, sort_order, status, create_user, update_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), parentId, code, name, levelNo, body.get("sortOrder") instanceof Number n ? n.intValue() : 0,
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_CREATE", "SUCCESS", Map.of("regionId", id, "code", code, "name", name));
        return Map.of("id", id, "code", code, "name", name, "levelNo", levelNo);
    }

    @Override
    public Map<String, Object> updateRegion(ActorContext actor, long id, Map<String, Object> body) {
        String code = requireText(body, "code", "区划编码不能为空");
        String name = requireText(body, "name", "区划名称不能为空");
        Long parentId = toLong(body.get("parentId"));
        if (parentId != null && parentId == id) throw TianquanBizException.badRequest("上级区划不能是自己");
        jdbc.update("UPDATE tq_region SET parent_id = ?, code = ?, name = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                parentId, code, name, strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_UPDATE", "SUCCESS", Map.of("regionId", id, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Override
    public void deleteRegion(ActorContext actor, long id) {
        Integer children = jdbc.queryForObject("SELECT COUNT(*) FROM tq_region WHERE deleted = FALSE AND tenant_id = ? AND parent_id = ?", Integer.class, actor.tenantId(), id);
        if (children != null && children > 0) throw TianquanBizException.conflict("该区划存在下级区划，无法删除");
        Integer orgs = jdbc.queryForObject("SELECT COUNT(*) FROM tq_org WHERE deleted = FALSE AND tenant_id = ? AND region_id = ?", Integer.class, actor.tenantId(), id);
        if (orgs != null && orgs > 0) throw TianquanBizException.conflict("该区划已关联 " + orgs + " 个组织，无法删除");
        jdbc.update("UPDATE tq_region SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?", actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_DELETE", "SUCCESS", Map.of("regionId", id));
    }

    @Override
    public List<Map<String, Object>> listOrganizations(ActorContext actor, String name, String code, Long regionId, String status) {
        long tid = actor.tenantId();
        Map<Long, String> regionNameById = new HashMap<>();
        for (Map<String, Object> reg : jdbc.queryForList(
                "SELECT id, name FROM tq_region WHERE deleted = FALSE AND tenant_id = ?", tid)) {
            regionNameById.put(((Number) reg.get("id")).longValue(), str(reg.get("name")));
        }
        TianquanCompiledScopeVO queryScope = TianquanDataScopeContext.currentQueryScope();
        Set<Long> deptOwningOrgs = resolveOrgIdsForDepts(tid, queryScope);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT o.id, o.parent_id, o.region_id, o.code, o.name, o.short_name, o.org_form, o.description, "
                        + "o.is_accounting_org, o.accounting_org_type, o.country_code, o.currency_code, o.function_type_codes, "
                        + "o.admin_region_id, o.admin_region_path, o.contact_name, o.contact_phone, o.address, o.postal_code, o.fax, o.email, "
                        + "o.id_type_code, o.registration_no, o.credit_code, o.branch_code, o.duns_code, o.company_name, o.company_type, "
                        + "o.legal_rep, o.registered_address, o.established_date, o.business_term_end, o.industry_code, o.business_scope, "
                        + "o.taxpayer_id, o.company_phone, o.bank_name, o.bank_account, o.taxpayer_type, o.status, o.create_user "
                        + "FROM tq_org o WHERE o.deleted = FALSE AND o.tenant_id = ? ORDER BY o.id", tid)) {
            Long rowId = toLong(r.get("id"));
            if (!matchesOrgScope(queryScope, rowId, toLong(r.get("create_user")), deptOwningOrgs, actor)) continue;
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) continue;
            Long rowRegionId = toLong(r.get("region_id"));
            if (regionId != null && !regionId.equals(rowRegionId)) continue;
            List<String> fnCodes = json.parseStringList(r.get("function_type_codes"));
            List<Long> arPath = json.parseLongList(r.get("admin_region_path"));
            Long adminRegionId = toLong(r.get("admin_region_id"));
            String registrationNo = strOrDefault(r.get("registration_no"), str(r.get("credit_code")));

            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("parentId", r.get("parent_id"));
            m.put("regionId", rowRegionId);
            m.put("regionName", rowRegionId == null ? null : regionNameById.get(rowRegionId));
            // 1. Basic info
            m.put("code", str(r.get("code")));
            m.put("name", str(r.get("name")));
            m.put("shortName", str(r.get("short_name")));
            m.put("orgForm", strOrDefault(r.get("org_form"), "COMPANY"));
            m.put("description", str(r.get("description")));
            // 2. Accounting org info
            boolean isAcct = Boolean.TRUE.equals(r.get("is_accounting_org"))
                    || (r.get("is_accounting_org") instanceof Number n && n.intValue() != 0);
            m.put("isAccountingOrg", isAcct);
            m.put("accountingOrgType", str(r.get("accounting_org_type")));
            // 3. Country & currency (master data owned by Tianshu)
            m.put("countryCode", str(r.get("country_code")));
            m.put("currencyCode", str(r.get("currency_code")));
            // 4. Function types
            m.put("functionTypeCodes", fnCodes);
            // 5. Geo & contact
            m.put("adminRegionId", adminRegionId);
            m.put("adminRegionPath", arPath);
            m.put("contactName", str(r.get("contact_name")));
            m.put("contactPhone", str(r.get("contact_phone")));
            m.put("address", str(r.get("address")));
            m.put("postalCode", str(r.get("postal_code")));
            m.put("fax", str(r.get("fax")));
            m.put("email", str(r.get("email")));
            // 6. Business registration & tax details
            m.put("idTypeCode", str(r.get("id_type_code")));
            m.put("registrationNo", registrationNo);
            m.put("creditCode", strOrDefault(r.get("credit_code"), registrationNo));
            m.put("branchCode", str(r.get("branch_code")));
            m.put("dunsCode", str(r.get("duns_code")));
            m.put("companyName", str(r.get("company_name")));
            m.put("companyType", str(r.get("company_type")));
            m.put("legalRep", str(r.get("legal_rep")));
            m.put("registeredAddress", str(r.get("registered_address")));
            m.put("establishedDate", str(r.get("established_date")));
            m.put("businessTermEnd", str(r.get("business_term_end")));
            m.put("industryCode", str(r.get("industry_code")));
            m.put("businessScope", str(r.get("business_scope")));
            m.put("taxpayerId", str(r.get("taxpayer_id")));
            m.put("companyPhone", str(r.get("company_phone")));
            m.put("bankName", str(r.get("bank_name")));
            m.put("bankAccount", str(r.get("bank_account")));
            m.put("taxpayerType", str(r.get("taxpayer_type")));
            m.put("status", str(r.get("status")));
            out.add(m);
        }
        return out;
    }

    private record OrgPayload(
            Long parentId, Long regionId, String code, String name, String shortName, String orgForm, String description,
            boolean isAccountingOrg, String accountingOrgType, String countryCode, String currencyCode,
            String functionTypeCodesJson, Long adminRegionId, String adminRegionPathJson,
            String contactName, String contactPhone, String address, String postalCode, String fax, String email,
            String idTypeCode, String registrationNo, String creditCode, String branchCode, String dunsCode,
            String companyName, String companyType, String legalRep, String registeredAddress,
            String establishedDate, String businessTermEnd, String industryCode, String businessScope,
            String taxpayerId, String companyPhone, String bankName, String bankAccount, String taxpayerType, String status
    ) {}

    private OrgPayload parseAndValidateOrgPayload(Map<String, Object> body) {
        String code = requireText(body, "code", "组织编码不能为空");
        String name = requireText(body, "name", "组织名称不能为空");
        boolean isAcct = Boolean.TRUE.equals(body.get("isAccountingOrg"))
                || "true".equalsIgnoreCase(str(body.get("isAccountingOrg")));
        String countryCode = str(body.get("countryCode")).toUpperCase(Locale.ROOT);
        String currencyCode = str(body.get("currencyCode")).toUpperCase(Locale.ROOT);
        String accountingOrgType = str(body.get("accountingOrgType")).toUpperCase(Locale.ROOT);
        if (isAcct) {
            if (countryCode.isEmpty()) throw TianquanBizException.badRequest("核算组织必须填写国家/地区");
            if (currencyCode.isEmpty()) throw TianquanBizException.badRequest("核算组织必须填写币种");
            if (accountingOrgType.isEmpty()) accountingOrgType = "LEGAL_ENTITY";
        } else {
            accountingOrgType = "";
        }
        List<String> fnCodes = toStringList(body.get("functionTypeCodes"));
        List<Long> arPath = toLongList(body.get("adminRegionPath"));
        Long adminRegionId = toLong(body.get("adminRegionId"));
        if (adminRegionId == null && !arPath.isEmpty()) {
            adminRegionId = arPath.getLast();
        }
        String registrationNo = strOrDefault(body.get("registrationNo"), str(body.get("creditCode")));
        String creditCode = strOrDefault(body.get("creditCode"), registrationNo);
        return new OrgPayload(
                toLong(body.get("parentId")),
                toLong(body.get("regionId")),
                code, name, str(body.get("shortName")), strOrDefault(body.get("orgForm"), "COMPANY").toUpperCase(Locale.ROOT),
                str(body.get("description")),
                isAcct, accountingOrgType, countryCode, currencyCode,
                json.toJson(fnCodes, "[]"),
                adminRegionId,
                json.toJson(arPath, "[]"),
                str(body.get("contactName")), str(body.get("contactPhone")), str(body.get("address")),
                str(body.get("postalCode")), str(body.get("fax")), str(body.get("email")),
                str(body.get("idTypeCode")).toUpperCase(Locale.ROOT),
                registrationNo, creditCode,
                str(body.get("branchCode")), str(body.get("dunsCode")),
                str(body.get("companyName")), str(body.get("companyType")),
                str(body.get("legalRep")), str(body.get("registeredAddress")),
                str(body.get("establishedDate")), str(body.get("businessTermEnd")),
                str(body.get("industryCode")).toUpperCase(Locale.ROOT), str(body.get("businessScope")),
                str(body.get("taxpayerId")), str(body.get("companyPhone")),
                str(body.get("bankName")), str(body.get("bankAccount")),
                str(body.get("taxpayerType")), strOrDefault(body.get("status"), "ACTIVE")
        );
    }

    @Override
    public Map<String, Object> createOrganization(ActorContext actor, Map<String, Object> body) {
        OrgPayload p = parseAndValidateOrgPayload(body);
        if (p.parentId() != null) {
            TianquanDataScopeContext.assertTargetWriteAllowed(p.parentId(), null);
        }
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_org (tenant_id, parent_id, region_id, code, name, short_name, org_form, description, "
                        + "is_accounting_org, accounting_org_type, country_code, currency_code, function_type_codes, "
                        + "admin_region_id, admin_region_path, contact_name, contact_phone, address, postal_code, fax, email, "
                        + "id_type_code, registration_no, credit_code, branch_code, duns_code, company_name, company_type, "
                        + "legal_rep, registered_address, established_date, business_term_end, industry_code, business_scope, "
                        + "taxpayer_id, company_phone, bank_name, bank_account, taxpayer_type, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), p.parentId(), p.regionId(), p.code(), p.name(), p.shortName(), p.orgForm(), p.description(),
                p.isAccountingOrg(), p.accountingOrgType(), p.countryCode(), p.currencyCode(), p.functionTypeCodesJson(),
                p.adminRegionId(), p.adminRegionPathJson(), p.contactName(), p.contactPhone(), p.address(), p.postalCode(), p.fax(), p.email(),
                p.idTypeCode(), p.registrationNo(), p.creditCode(), p.branchCode(), p.dunsCode(), p.companyName(), p.companyType(),
                p.legalRep(), p.registeredAddress(), p.establishedDate(), p.businessTermEnd(), p.industryCode(), p.businessScope(),
                p.taxpayerId(), p.companyPhone(), p.bankName(), p.bankAccount(), p.taxpayerType(), p.status(),
                actor.userId(), actor.userId());
        opLog.record(actor, "IAM_ORG", "tianquan", "ORG_CREATE", "SUCCESS",
                Map.of("orgId", id, "code", p.code(), "name", p.name(), "orgForm", p.orgForm(), "isAccountingOrg", p.isAccountingOrg()));
        return Map.of("id", id, "code", p.code(), "name", p.name());
    }

    @Override
    public Map<String, Object> updateOrganization(ActorContext actor, long id, Map<String, Object> body) {
        assertOrgRowWriteAllowed(actor, id);
        OrgPayload p = parseAndValidateOrgPayload(body);
        jdbc.update(
                "UPDATE tq_org SET parent_id = ?, region_id = ?, code = ?, name = ?, short_name = ?, org_form = ?, description = ?, "
                        + "is_accounting_org = ?, accounting_org_type = ?, country_code = ?, currency_code = ?, function_type_codes = ?, "
                        + "admin_region_id = ?, admin_region_path = ?, contact_name = ?, contact_phone = ?, address = ?, postal_code = ?, fax = ?, email = ?, "
                        + "id_type_code = ?, registration_no = ?, credit_code = ?, branch_code = ?, duns_code = ?, company_name = ?, company_type = ?, "
                        + "legal_rep = ?, registered_address = ?, established_date = ?, business_term_end = ?, industry_code = ?, business_scope = ?, "
                        + "taxpayer_id = ?, company_phone = ?, bank_name = ?, bank_account = ?, taxpayer_type = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                p.parentId(), p.regionId(), p.code(), p.name(), p.shortName(), p.orgForm(), p.description(),
                p.isAccountingOrg(), p.accountingOrgType(), p.countryCode(), p.currencyCode(), p.functionTypeCodesJson(),
                p.adminRegionId(), p.adminRegionPathJson(), p.contactName(), p.contactPhone(), p.address(), p.postalCode(), p.fax(), p.email(),
                p.idTypeCode(), p.registrationNo(), p.creditCode(), p.branchCode(), p.dunsCode(), p.companyName(), p.companyType(),
                p.legalRep(), p.registeredAddress(), p.establishedDate(), p.businessTermEnd(), p.industryCode(), p.businessScope(),
                p.taxpayerId(), p.companyPhone(), p.bankName(), p.bankAccount(), p.taxpayerType(), p.status(),
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ORG", "tianquan", "ORG_UPDATE", "SUCCESS",
                Map.of("orgId", id, "code", p.code(), "name", p.name(), "orgForm", p.orgForm(), "isAccountingOrg", p.isAccountingOrg()));
        return Map.of("id", id, "code", p.code(), "name", p.name());
    }

    @Override
    public void deleteOrganization(ActorContext actor, long id) {
        assertOrgRowWriteAllowed(actor, id);
        Integer depts = jdbc.queryForObject("SELECT COUNT(*) FROM tq_dept WHERE deleted = FALSE AND tenant_id = ? AND org_id = ?", Integer.class, actor.tenantId(), id);
        if (depts != null && depts > 0) throw TianquanBizException.conflict("该组织下仍存在 " + depts + " 个部门，无法删除");
        jdbc.update("UPDATE tq_org SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?", actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ORG", "tianquan", "ORG_DELETE", "SUCCESS", Map.of("orgId", id));
    }

    @Override
    public List<Map<String, Object>> listDepartments(ActorContext actor, Long orgId, String name, String code, String status) {
        long tid = actor.tenantId();
        Map<Long, String> orgNameById = new HashMap<>();
        for (Map<String, Object> o : jdbc.queryForList(
                "SELECT id, name FROM tq_org WHERE tenant_id = ?", tid)) {
            orgNameById.put(((Number) o.get("id")).longValue(), str(o.get("name")));
        }
        Map<Long, String> staffNameById = new HashMap<>();
        for (Map<String, Object> s : jdbc.queryForList(
                "SELECT id, name FROM tq_staff WHERE tenant_id = ?", tid)) {
            staffNameById.put(((Number) s.get("id")).longValue(), str(s.get("name")));
        }
        TianquanCompiledScopeVO queryScope = TianquanDataScopeContext.currentQueryScope();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT d.id, d.org_id, d.parent_id, d.code, d.name, d.manager_staff_id, d.status, d.create_user "
                        + "FROM tq_dept d WHERE d.deleted = FALSE AND d.tenant_id = ? ORDER BY d.org_id, d.id", tid)) {
            Long rowDeptId = toLong(r.get("id"));
            Long rowOrgId = toLong(r.get("org_id"));
            if (queryScope != null && !queryScope.matchesRow(
                    rowOrgId, rowDeptId, toLong(r.get("create_user")), null,
                    actor.userId(), TianquanDataScopeContext.currentSelfIdentifiers())) continue;
            if (orgId != null && !orgId.equals(rowOrgId)) continue;
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) continue;
            Long managerId = toLong(r.get("manager_staff_id"));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id")); m.put("orgId", rowOrgId); m.put("orgName", rowOrgId == null ? null : orgNameById.get(rowOrgId)); m.put("parentId", r.get("parent_id"));
            m.put("code", r.get("code")); m.put("name", r.get("name")); m.put("managerStaffId", managerId); m.put("managerName", managerId == null ? null : staffNameById.get(managerId)); m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> createDepartment(ActorContext actor, Map<String, Object> body) {
        Long orgId = toLong(body.get("orgId"));
        if (orgId == null) throw TianquanBizException.badRequest("所属组织不能为空");
        Long parentId = toLong(body.get("parentId"));
        TianquanDataScopeContext.assertTargetWriteAllowed(orgId, parentId);
        String code = requireText(body, "code", "部门编码不能为空");
        String name = requireText(body, "name", "部门名称不能为空");
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_dept (tenant_id, org_id, parent_id, code, name, manager_staff_id, status, create_user, update_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), orgId, toLong(body.get("parentId")), code, name, toLong(body.get("managerStaffId")),
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_DEPT", "tianquan", "DEPT_CREATE", "SUCCESS", Map.of("deptId", id, "orgId", orgId, "code", code, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Override
    public Map<String, Object> updateDepartment(ActorContext actor, long id, Map<String, Object> body) {
        assertDeptRowWriteAllowed(actor, id);
        String code = requireText(body, "code", "部门编码不能为空");
        String name = requireText(body, "name", "部门名称不能为空");
        jdbc.update("UPDATE tq_dept SET org_id = COALESCE(?, org_id), parent_id = ?, code = ?, name = ?, manager_staff_id = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                toLong(body.get("orgId")), toLong(body.get("parentId")), code, name, toLong(body.get("managerStaffId")),
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_DEPT", "tianquan", "DEPT_UPDATE", "SUCCESS", Map.of("deptId", id, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Override
    public void deleteDepartment(ActorContext actor, long id) {
        assertDeptRowWriteAllowed(actor, id);
        Integer children = jdbc.queryForObject("SELECT COUNT(*) FROM tq_dept WHERE deleted = FALSE AND tenant_id = ? AND parent_id = ?", Integer.class, actor.tenantId(), id);
        if (children != null && children > 0) throw TianquanBizException.conflict("该部门存在子部门，无法删除");
        Integer staffs = jdbc.queryForObject("SELECT COUNT(*) FROM tq_staff WHERE deleted = FALSE AND tenant_id = ? AND dept_id = ? AND status = 'ACTIVE'", Integer.class, actor.tenantId(), id);
        if (staffs != null && staffs > 0) throw TianquanBizException.conflict("该部门仍有在职职员，无法删除");
        jdbc.update("UPDATE tq_dept SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?", actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_DEPT", "tianquan", "DEPT_DELETE", "SUCCESS", Map.of("deptId", id));
    }

    @Override
    public List<Map<String, Object>> listPositions(ActorContext actor, Long deptId, String name, String code, String sequence, String status) {
        long tid = actor.tenantId();
        Map<Long, String> deptNameById = new HashMap<>();
        Map<Long, Long> deptOrgById = new HashMap<>();
        for (Map<String, Object> d : jdbc.queryForList(
                "SELECT id, org_id, name FROM tq_dept WHERE tenant_id = ?", tid)) {
            long did = ((Number) d.get("id")).longValue();
            deptNameById.put(did, str(d.get("name")));
            Long oid = toLong(d.get("org_id"));
            if (oid != null) deptOrgById.put(did, oid);
        }
        Map<Long, Long> activeStaffCountByPos = new HashMap<>();
        for (Map<String, Object> sc : jdbc.queryForList(
                "SELECT position_id, COUNT(*) AS cnt FROM tq_staff WHERE deleted = FALSE AND status = 'ACTIVE' AND tenant_id = ? AND position_id IS NOT NULL GROUP BY position_id", tid)) {
            activeStaffCountByPos.put(((Number) sc.get("position_id")).longValue(), ((Number) sc.get("cnt")).longValue());
        }
        TianquanCompiledScopeVO queryScope = TianquanDataScopeContext.currentQueryScope();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT p.id, p.dept_id, p.code, p.name, p.sequence, p.grade, p.status, p.create_user "
                        + "FROM tq_position p WHERE p.deleted = FALSE AND p.tenant_id = ? ORDER BY p.id", tid)) {
            Long rowDeptId = toLong(r.get("dept_id"));
            Long rowOrgId = rowDeptId == null ? null : deptOrgById.get(rowDeptId);
            if (queryScope != null && !queryScope.matchesRow(
                    rowOrgId, rowDeptId, toLong(r.get("create_user")), null,
                    actor.userId(), TianquanDataScopeContext.currentSelfIdentifiers())) continue;
            if (deptId != null && !deptId.equals(rowDeptId)) continue;
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("sequence"), sequence) || !matchesExact(r.get("status"), status)) continue;
            long posId = ((Number) r.get("id")).longValue();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", posId); m.put("deptId", rowDeptId); m.put("deptName", rowDeptId == null ? null : deptNameById.get(rowDeptId)); m.put("code", r.get("code"));
            m.put("name", r.get("name")); m.put("sequence", r.get("sequence")); m.put("grade", r.get("grade"));
            m.put("status", r.get("status")); m.put("activeStaffCount", activeStaffCountByPos.getOrDefault(posId, 0L));
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> createPosition(ActorContext actor, Map<String, Object> body) {
        Long posDeptId = toLong(body.get("deptId"));
        Long posOrgId = lookupDeptOrgId(actor.tenantId(), posDeptId);
        TianquanDataScopeContext.assertTargetWriteAllowed(posOrgId, posDeptId);
        String code = requireText(body, "code", "岗位编码不能为空");
        String name = requireText(body, "name", "岗位名称不能为空");
        String sequence = strOrDefault(body.get("sequence"), "BASIC");
        String grade = strOrDefault(body.get("grade"), "BASIC".equals(sequence) ? "P5" : "M1");
        DirectoryPolicy.validatePositionSequenceGrade(sequence, grade);
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_position (tenant_id, dept_id, code, name, sequence, grade, status, create_user, update_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), toLong(body.get("deptId")), code, name, sequence, grade, strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_POSITION", "tianquan", "POSITION_CREATE", "SUCCESS", Map.of("positionId", id, "code", code, "sequence", sequence, "grade", grade));
        return Map.of("id", id, "code", code, "name", name, "sequence", sequence, "grade", grade);
    }

    @Override
    public Map<String, Object> updatePosition(ActorContext actor, long id, Map<String, Object> body) {
        assertPositionRowWriteAllowed(actor, id);
        String code = requireText(body, "code", "岗位编码不能为空");
        String name = requireText(body, "name", "岗位名称不能为空");
        String sequence = strOrDefault(body.get("sequence"), "BASIC");
        String grade = strOrDefault(body.get("grade"), "BASIC".equals(sequence) ? "P5" : "M1");
        String status = strOrDefault(body.get("status"), "ACTIVE");
        DirectoryPolicy.validatePositionSequenceGrade(sequence, grade);
        if ("DISABLED".equalsIgnoreCase(status)) assertPositionNotOccupied(actor.tenantId(), id, "停用");
        jdbc.update("UPDATE tq_position SET dept_id = ?, code = ?, name = ?, sequence = ?, grade = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                toLong(body.get("deptId")), code, name, sequence, grade, status, actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_POSITION", "tianquan", "POSITION_UPDATE", "SUCCESS", Map.of("positionId", id, "name", name, "status", status));
        return Map.of("id", id, "code", code, "name", name, "status", status);
    }

    @Override
    public void deletePosition(ActorContext actor, long id) {
        assertPositionRowWriteAllowed(actor, id);
        assertPositionNotOccupied(actor.tenantId(), id, "删除");
        jdbc.update("UPDATE tq_position SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?", actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_POSITION", "tianquan", "POSITION_DELETE", "SUCCESS", Map.of("positionId", id));
    }

    private void assertPositionNotOccupied(long tenantId, long positionId, String verb) {
        Integer primaryCnt = jdbc.queryForObject("SELECT COUNT(*) FROM tq_staff WHERE deleted = FALSE AND tenant_id = ? AND status = 'ACTIVE' AND position_id = ?", Integer.class, tenantId, positionId);
        if (primaryCnt != null && primaryCnt > 0) throw TianquanBizException.conflict("无法" + verb + "岗位：当前仍有 " + primaryCnt + " 名在职职员担任此岗位");
        for (Map<String, Object> s : jdbc.queryForList("SELECT extra_position_ids FROM tq_staff WHERE deleted = FALSE AND tenant_id = ? AND status = 'ACTIVE'", tenantId)) {
            if (json.parseLongList(s.get("extra_position_ids")).contains(positionId)) throw TianquanBizException.conflict("无法" + verb + "岗位：仍有在职职员兼任此岗位");
        }
    }

    @Override
    public List<Map<String, Object>> listUsers(ActorContext actor, String username, String realName, String mobile, String email, String status) {
        TianquanCompiledScopeVO queryScope = TianquanDataScopeContext.currentQueryScope();
        Set<Long> tenantStaffUserIds = actor.superAdmin()
                ? Set.of()
                : loadScopedStaffUserIds(actor, queryScope);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT id, username, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards, status, create_user FROM tq_user WHERE deleted = FALSE ORDER BY id")) {
            long uid = ((Number) r.get("id")).longValue();
            Long rowCreateUser = toLong(r.get("create_user"));
            if (!actor.superAdmin()) {
                if (queryScope != null && !queryScope.all()) {
                    boolean selfRow = Objects.equals(actor.userId(), uid) || Objects.equals(actor.userId(), rowCreateUser);
                    if (!selfRow && !tenantStaffUserIds.contains(uid)) {
                        continue;
                    }
                } else if (!isUserVisibleToTenant(actor, uid, rowCreateUser, tenantStaffUserIds)) {
                    continue;
                }
            }
            if (!matches(r.get("username"), username) || !matches(r.get("real_name"), realName)
                    || !matches(r.get("mobile"), mobile) || !matches(r.get("email"), email) || !matchesExact(r.get("status"), status)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id")); m.put("username", r.get("username")); m.put("realName", r.get("real_name"));
            m.put("avatarUrl", r.get("avatar_url")); m.put("gender", r.get("gender")); m.put("ethnicity", r.get("ethnicity"));
            m.put("email", r.get("email")); m.put("mobile", r.get("mobile"));
            m.put("identityDocs", json.parseMapList(r.get("identity_docs"))); m.put("bankCards", json.parseMapList(r.get("bank_cards")));
            m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    private Set<Long> loadTenantAssociatedStaffUserIds(long tenantId) {
        Set<Long> ids = new LinkedHashSet<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT DISTINCT user_id FROM tq_staff WHERE deleted = FALSE AND tenant_id = ?", tenantId)) {
            Long uid = toLong(r.get("user_id"));
            if (uid != null) {
                ids.add(uid);
            }
        }
        return ids;
    }

    private boolean isUserVisibleToTenant(ActorContext actor, long userId, Long createUser, Set<Long> tenantStaffUserIds) {
        if (Objects.equals(actor.userId(), userId) || tenantStaffUserIds.contains(userId)) {
            return true;
        }
        return createUser != null && (Objects.equals(actor.userId(), createUser) || tenantStaffUserIds.contains(createUser));
    }

    private void assertTenantCanManageUser(ActorContext actor, long targetUserId) {
        if (actor.superAdmin()) {
            return;
        }
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT id, create_user FROM tq_user WHERE id = ? AND deleted = FALSE", targetUserId);
        if (rows.isEmpty()) {
            throw TianquanBizException.notFound("用户不存在");
        }
        Set<Long> tenantStaffUserIds = loadTenantAssociatedStaffUserIds(actor.tenantId());
        Long rowCreateUser = toLong(rows.getFirst().get("create_user"));
        if (!isUserVisibleToTenant(actor, targetUserId, rowCreateUser, tenantStaffUserIds)) {
            throw TianquanBizException.forbidden("无权操作非本企业租户关联的用户账号");
        }
        TianquanCompiledScopeVO actionScope = TianquanDataScopeContext.currentActionScope();
        if (actionScope != null && !actionScope.all()) {
            boolean selfRow = Objects.equals(actor.userId(), targetUserId) || Objects.equals(actor.userId(), rowCreateUser);
            Set<Long> scopedStaffUserIds = loadScopedStaffUserIds(actor, actionScope);
            if (!selfRow && !scopedStaffUserIds.contains(targetUserId)) {
                throw TianquanBizException.forbidden("当前数据权限范围不允许操作该用户账号");
            }
        }
    }

    @Override
    public Map<String, Object> createUser(ActorContext actor, Map<String, Object> body) {
        String username = requireText(body, "username", "登录账号不能为空");
        String realName = requireText(body, "realName", "真实姓名不能为空");
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_user (username, password_hash, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards, status, create_user, update_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                username, "{noop}" + strOrDefault(body.get("password"), "ChangeMe@2026"), realName, str(body.get("avatarUrl")),
                strOrDefault(body.get("gender"), "UNDISCLOSED"), str(body.get("ethnicity")), str(body.get("email")), str(body.get("mobile")),
                json.toJson(body.get("identityDocs"), "[]"), json.toJson(body.get("bankCards"), "[]"),
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_USER", "tianquan", "USER_CREATE", "SUCCESS", Map.of("userId", id, "username", username, "realName", realName));
        return Map.of("id", id, "username", username, "realName", realName);
    }

    @Override
    public Map<String, Object> updateUser(ActorContext actor, long id, Map<String, Object> body) {
        assertTenantCanManageUser(actor, id);
        String realName = requireText(body, "realName", "真实姓名不能为空");
        String effStatus = strOrDefault(body.get("status"), "ACTIVE");
        jdbc.update("UPDATE tq_user SET real_name = ?, avatar_url = ?, gender = ?, ethnicity = ?, email = ?, mobile = ?, identity_docs = ?, bank_cards = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                realName, str(body.get("avatarUrl")), strOrDefault(body.get("gender"), "UNDISCLOSED"), str(body.get("ethnicity")),
                str(body.get("email")), str(body.get("mobile")), json.toJson(body.get("identityDocs"), "[]"), json.toJson(body.get("bankCards"), "[]"),
                effStatus, actor.userId(), id);
        if (!"ACTIVE".equalsIgnoreCase(effStatus)) {
            revokeAllUserSessionsAcrossTenants(id);
        }
        opLog.record(actor, "IAM_USER", "tianquan", "USER_UPDATE", "SUCCESS", Map.of("userId", id, "realName", realName));
        return Map.of("id", id, "realName", realName);
    }

    @Override
    public void updateUserStatus(ActorContext actor, long id, String status, String reason) {
        assertTenantCanManageUser(actor, id);
        jdbc.update("UPDATE tq_user SET status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE", status, actor.userId(), id);
        if (!"ACTIVE".equalsIgnoreCase(status)) {
            revokeAllUserSessionsAcrossTenants(id);
        }
        opLog.record(actor, "IAM_USER", "tianquan", "USER_STATUS_CHANGE", "SUCCESS", Map.of("userId", id, "status", status, "reason", str(reason)));
    }

    private void revokeAllUserSessionsAcrossTenants(long userId) {
        Set<Long> tenantIds = new LinkedHashSet<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT DISTINCT tenant_id FROM tq_device_session WHERE user_id = ? AND revoked = FALSE", userId)) {
            tenantIds.add(((Number) r.get("tenant_id")).longValue());
        }
        for (Map<String, Object> r : jdbc.queryForList("SELECT DISTINCT tenant_id FROM tq_staff WHERE user_id = ? AND deleted = FALSE", userId)) {
            tenantIds.add(((Number) r.get("tenant_id")).longValue());
        }
        jdbc.update("UPDATE tq_device_session SET revoked = TRUE, revoked_at = CURRENT_TIMESTAMP WHERE user_id = ? AND revoked = FALSE", userId);
        for (Long tid : tenantIds) {
            sessionStore.revokeAllChannels(tid, userId);
        }
    }

    @Override
    public List<Map<String, Object>> listStaffs(ActorContext actor, Long orgId, Long deptId, String empNo, String name, String status) {
        long tid = actor.tenantId();
        Map<Long, List<Map<String, Object>>> rolesByStaff = new HashMap<>();
        for (Map<String, Object> sr : jdbc.queryForList(
                "SELECT sr.staff_id, r.id AS role_id, r.code, r.name FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id WHERE sr.tenant_id = ? AND r.deleted = FALSE ORDER BY r.id", tid)) {
            rolesByStaff.computeIfAbsent(((Number) sr.get("staff_id")).longValue(), k -> new ArrayList<>())
                    .add(Map.of("id", sr.get("role_id"), "code", sr.get("code"), "name", sr.get("name")));
        }
        Map<Long, String> orgNameById = new HashMap<>();
        for (Map<String, Object> o : jdbc.queryForList("SELECT id, name FROM tq_org WHERE tenant_id = ?", tid)) {
            orgNameById.put(((Number) o.get("id")).longValue(), str(o.get("name")));
        }
        Map<Long, String> deptNameById = new HashMap<>();
        for (Map<String, Object> d : jdbc.queryForList("SELECT id, name FROM tq_dept WHERE tenant_id = ?", tid)) {
            deptNameById.put(((Number) d.get("id")).longValue(), str(d.get("name")));
        }
        Map<Long, String> posNameById = new HashMap<>();
        for (Map<String, Object> p : jdbc.queryForList("SELECT id, name FROM tq_position WHERE tenant_id = ?", tid)) {
            posNameById.put(((Number) p.get("id")).longValue(), str(p.get("name")));
        }
        TianquanCompiledScopeVO queryScope = TianquanDataScopeContext.currentQueryScope();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT s.id, s.user_id, u.username, s.emp_no, s.name, s.org_id, s.dept_id, "
                        + "s.extra_dept_ids, s.position_id, s.extra_position_ids, s.hire_date, s.leave_date, "
                        + "s.bio, s.work_experiences, s.education_experiences, s.resumes, s.status, s.create_user "
                        + "FROM tq_staff s LEFT JOIN tq_user u ON u.id = s.user_id "
                        + "WHERE s.deleted = FALSE AND s.tenant_id = ? ORDER BY s.id", tid)) {
            Long rowOrgId = toLong(r.get("org_id"));
            Long rowDeptId = toLong(r.get("dept_id"));
            List<Long> rowExtraDepts = json.parseLongList(r.get("extra_dept_ids"));
            if (!matchesStaffScope(queryScope, rowOrgId, rowDeptId, rowExtraDepts, toLong(r.get("user_id")), toLong(r.get("create_user")), actor)) {
                continue;
            }
            Long rowPosId = toLong(r.get("position_id"));
            if (orgId != null && !orgId.equals(rowOrgId)) continue;
            if (deptId != null && !deptId.equals(rowDeptId)) continue;
            if (!matches(r.get("emp_no"), empNo) || !matches(r.get("name"), name) || !matchesExact(r.get("status"), status)) continue;
            long sid = ((Number) r.get("id")).longValue();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", sid); m.put("userId", r.get("user_id")); m.put("username", r.get("username")); m.put("empNo", r.get("emp_no"));
            m.put("name", r.get("name")); m.put("orgId", rowOrgId); m.put("orgName", rowOrgId == null ? null : orgNameById.get(rowOrgId)); m.put("deptId", rowDeptId);
            m.put("deptName", rowDeptId == null ? null : deptNameById.get(rowDeptId)); m.put("extraDeptIds", json.parseLongList(r.get("extra_dept_ids")));
            m.put("positionId", rowPosId); m.put("positionName", rowPosId == null ? null : posNameById.get(rowPosId)); m.put("extraPositionIds", json.parseLongList(r.get("extra_position_ids")));
            m.put("hireDate", r.get("hire_date")); m.put("leaveDate", r.get("leave_date")); m.put("bio", r.get("bio"));
            m.put("workExperiences", json.parseMapList(r.get("work_experiences"))); m.put("educationExperiences", json.parseMapList(r.get("education_experiences")));
            m.put("resumes", json.parseMapList(r.get("resumes"))); m.put("status", r.get("status")); m.put("roles", rolesByStaff.getOrDefault(sid, List.of()));
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> createStaff(ActorContext actor, Map<String, Object> body) {
        Long userId = toLong(body.get("userId"));
        if (userId == null) throw TianquanBizException.badRequest("必须关联一个全局用户");
        TianquanDataScopeContext.assertTargetWriteAllowed(toLong(body.get("orgId")), toLong(body.get("deptId")));
        String name = requireText(body, "name", "职员姓名不能为空");
        String empNo = str(body.get("empNo"));
        if (empNo.isBlank()) empNo = allocateNextEmpNo(actor.tenantId());
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_staff (tenant_id, user_id, emp_no, name, org_id, dept_id, extra_dept_ids, position_id, extra_position_ids, hire_date, leave_date, bio, work_experiences, education_experiences, resumes, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), userId, empNo, name, toLong(body.get("orgId")), toLong(body.get("deptId")),
                json.toJson(body.get("extraDeptIds"), "[]"), toLong(body.get("positionId")), json.toJson(body.get("extraPositionIds"), "[]"),
                str(body.get("hireDate")), str(body.get("leaveDate")), str(body.get("bio")),
                json.toJson(body.get("workExperiences"), "[]"), json.toJson(body.get("educationExperiences"), "[]"),
                json.toJson(body.get("resumes"), "[]"), strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_CREATE", "SUCCESS", Map.of("staffId", id, "empNo", empNo, "name", name));
        return Map.of("id", id, "empNo", empNo, "name", name);
    }

    @Override
    public Map<String, Object> updateStaff(ActorContext actor, long id, Map<String, Object> body) {
        assertStaffRowWriteAllowed(actor, id);
        TianquanDataScopeContext.assertTargetWriteAllowed(toLong(body.get("orgId")), toLong(body.get("deptId")));
        String name = requireText(body, "name", "职员姓名不能为空");
        jdbc.update("UPDATE tq_staff SET name = ?, org_id = ?, dept_id = ?, extra_dept_ids = ?, position_id = ?, extra_position_ids = ?, hire_date = ?, leave_date = ?, bio = ?, work_experiences = ?, education_experiences = ?, resumes = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                name, toLong(body.get("orgId")), toLong(body.get("deptId")), json.toJson(body.get("extraDeptIds"), "[]"),
                toLong(body.get("positionId")), json.toJson(body.get("extraPositionIds"), "[]"), str(body.get("hireDate")), str(body.get("leaveDate")),
                str(body.get("bio")), json.toJson(body.get("workExperiences"), "[]"), json.toJson(body.get("educationExperiences"), "[]"),
                json.toJson(body.get("resumes"), "[]"), strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_UPDATE", "SUCCESS", Map.of("staffId", id, "name", name));
        return Map.of("id", id, "name", name);
    }

    @Override
    public void archiveStaff(ActorContext actor, long id, String leaveDate, String reason) {
        assertStaffRowWriteAllowed(actor, id);
        String effLeave = (leaveDate == null || leaveDate.isBlank()) ? LocalDate.now().toString() : leaveDate.trim();
        jdbc.update("UPDATE tq_staff SET status = 'ARCHIVED', leave_date = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                effLeave, actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_ARCHIVE", "SUCCESS", Map.of("staffId", id, "leaveDate", effLeave, "reason", str(reason)));
    }

    @Override
    public Map<String, Object> bindStaffRoles(ActorContext actor, long staffId, List<Long> roleIds, String reason) {
        assertStaffRowWriteAllowed(actor, staffId);
        Set<Long> uniqueIds = new LinkedHashSet<>(roleIds == null ? List.of() : roleIds);
        for (Long rid : uniqueIds) {
            List<Map<String, Object>> rr = jdbc.queryForList("SELECT id, tenant_id, name, is_platform_admin FROM tq_role WHERE deleted = FALSE AND id = ?", rid);
            if (rr.isEmpty()) throw TianquanBizException.badRequest("角色不存在: " + rid);
            long rTid = ((Number) rr.getFirst().get("tenant_id")).longValue();
            boolean plat = Boolean.TRUE.equals(rr.getFirst().get("is_platform_admin"));
            if (!actor.superAdmin() && (rTid == -1L || plat || (rTid > 0 && rTid != actor.tenantId()))) {
                throw TianquanBizException.forbidden("无权分配该角色: " + rr.getFirst().get("name"));
            }
        }
        for (Long rid : uniqueIds) {
            for (Map<String, Object> mx : jdbc.queryForList(
                    "SELECT m.mutex_role_id, r1.name AS n1, r2.name AS n2 FROM tq_role_mutex m JOIN tq_role r1 ON r1.id = m.role_id JOIN tq_role r2 ON r2.id = m.mutex_role_id WHERE m.role_id = ?", rid)) {
                if (uniqueIds.contains(((Number) mx.get("mutex_role_id")).longValue())) {
                    throw TianquanBizException.conflict("角色互斥冲突：不能同时绑定「" + mx.get("n1") + "」与「" + mx.get("n2") + "」");
                }
            }
        }
        jdbc.update("DELETE FROM tq_staff_role WHERE staff_id = ? AND tenant_id = ?", staffId, actor.tenantId());
        for (Long rid : uniqueIds) jdbc.update("INSERT INTO tq_staff_role (tenant_id, staff_id, role_id) VALUES (?, ?, ?)", actor.tenantId(), staffId, rid);
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_ROLE_BIND", "SUCCESS", Map.of("staffId", staffId, "roleIds", uniqueIds, "reason", str(reason)));
        return Map.of("staffId", staffId, "roleIds", uniqueIds);
    }

    @Override
    public Map<String, Object> getEmpNoRule(ActorContext actor) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT prefix, date_format, seq_length, next_seq FROM tq_emp_no_rule WHERE tenant_id = ?", actor.tenantId());
        if (rows.isEmpty()) return Map.of("prefix", "EMP", "dateFormat", "YYYY", "seqLength", 4, "nextSeq", 1, "preview", DirectoryPolicy.formatEmpNo("EMP", "YYYY", 4, 1));
        Map<String, Object> r = rows.getFirst();
        String prefix = str(r.get("prefix")), df = str(r.get("date_format"));
        int len = ((Number) r.get("seq_length")).intValue(), seq = ((Number) r.get("next_seq")).intValue();
        return Map.of("prefix", prefix, "dateFormat", df, "seqLength", len, "nextSeq", seq, "preview", DirectoryPolicy.formatEmpNo(prefix, df, len, seq));
    }

    @Override
    public Map<String, Object> saveEmpNoRule(ActorContext actor, Map<String, Object> body) {
        String prefix = strOrDefault(body.get("prefix"), "EMP");
        String df = strOrDefault(body.get("dateFormat"), "YYYY");
        int len = body.get("seqLength") instanceof Number n ? Math.max(2, Math.min(8, n.intValue())) : 4;
        int nextSeq = body.get("nextSeq") instanceof Number n ? Math.max(1, n.intValue()) : 1;
        if (jdbc.update("UPDATE tq_emp_no_rule SET prefix = ?, date_format = ?, seq_length = ?, next_seq = ?, update_time = CURRENT_TIMESTAMP WHERE tenant_id = ?", prefix, df, len, nextSeq, actor.tenantId()) == 0) {
            jdbc.update("INSERT INTO tq_emp_no_rule (tenant_id, prefix, date_format, seq_length, next_seq) VALUES (?, ?, ?, ?, ?)", actor.tenantId(), prefix, df, len, nextSeq);
        }
        opLog.record(actor, "IAM_STAFF", "tianquan", "EMP_NO_RULE_UPDATE", "SUCCESS", Map.of("prefix", prefix, "dateFormat", df));
        return getEmpNoRule(actor);
    }

    private String allocateNextEmpNo(long tenantId) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT prefix, date_format, seq_length, next_seq FROM tq_emp_no_rule WHERE tenant_id = ?", tenantId);
        if (rows.isEmpty()) return DirectoryPolicy.formatEmpNo("EMP", "YYYY", 4, 1);
        Map<String, Object> r = rows.getFirst();
        int seq = ((Number) r.get("next_seq")).intValue();
        jdbc.update("UPDATE tq_emp_no_rule SET next_seq = next_seq + 1, update_time = CURRENT_TIMESTAMP WHERE tenant_id = ?", tenantId);
        return DirectoryPolicy.formatEmpNo(str(r.get("prefix")), str(r.get("date_format")), ((Number) r.get("seq_length")).intValue(), seq);
    }

    private List<String> ensureTianquanIncluded(List<String> apps) {
        Set<String> set = new LinkedHashSet<>();
        set.add("tianquan");
        set.addAll(apps);
        return new ArrayList<>(set);
    }

    private Set<Long> resolveOrgIdsForDepts(long tenantId, TianquanCompiledScopeVO scope) {
        if (scope == null || scope.all() || scope.deny() || scope.deptIds().isEmpty()) {
            return Set.of();
        }
        Set<Long> deptSet = new LinkedHashSet<>(scope.deptIds());
        Set<Long> orgIds = new LinkedHashSet<>();
        for (Map<String, Object> d : jdbc.queryForList(
                "SELECT id, org_id FROM tq_dept WHERE tenant_id = ? AND deleted = FALSE", tenantId)) {
            Long did = toLong(d.get("id"));
            Long oid = toLong(d.get("org_id"));
            if (did != null && oid != null && deptSet.contains(did)) {
                orgIds.add(oid);
            }
        }
        return orgIds;
    }

    private boolean matchesOrgScope(
            TianquanCompiledScopeVO scope, Long rowOrgId, Long rowCreateUser, Set<Long> deptOwningOrgs, ActorContext actor) {
        if (scope == null || scope.all()) return true;
        if (scope.deny()) return false;
        if (scope.matchesRow(rowOrgId, null, rowCreateUser, null, actor.userId(), TianquanDataScopeContext.currentSelfIdentifiers())) {
            return true;
        }
        return rowOrgId != null && deptOwningOrgs.contains(rowOrgId);
    }

    private boolean matchesStaffScope(
            TianquanCompiledScopeVO scope, Long rowOrgId, Long rowDeptId, List<Long> extraDeptIds,
            Long rowUserId, Long rowCreateUser, ActorContext actor) {
        if (scope == null || scope.all()) return true;
        if (scope.deny()) return false;
        Set<String> selfIds = TianquanDataScopeContext.currentSelfIdentifiers();
        if (scope.matchesRow(rowOrgId, rowDeptId, rowUserId, null, actor.userId(), selfIds)) {
            return true;
        }
        if (rowCreateUser != null && Objects.equals(actor.userId(), rowCreateUser)) {
            return true;
        }
        if (!scope.selfOnly() && extraDeptIds != null && !extraDeptIds.isEmpty()) {
            for (Long ed : extraDeptIds) {
                if (ed != null && scope.deptIds().contains(ed)) {
                    return true;
                }
            }
        }
        return false;
    }

    private Set<Long> loadScopedStaffUserIds(ActorContext actor, TianquanCompiledScopeVO scope) {
        if (scope == null || scope.all()) {
            return loadTenantAssociatedStaffUserIds(actor.tenantId());
        }
        if (scope.deny()) {
            return Set.of();
        }
        Set<Long> ids = new LinkedHashSet<>();
        for (Map<String, Object> s : jdbc.queryForList(
                "SELECT user_id, org_id, dept_id, extra_dept_ids, create_user FROM tq_staff WHERE deleted = FALSE AND tenant_id = ?",
                actor.tenantId())) {
            Long uid = toLong(s.get("user_id"));
            if (uid == null) continue;
            if (matchesStaffScope(scope, toLong(s.get("org_id")), toLong(s.get("dept_id")),
                    json.parseLongList(s.get("extra_dept_ids")), uid, toLong(s.get("create_user")), actor)) {
                ids.add(uid);
            }
        }
        return ids;
    }

    private Long lookupDeptOrgId(long tenantId, Long deptId) {
        if (deptId == null || deptId <= 0L) return null;
        List<Long> rows = jdbc.queryForList(
                "SELECT org_id FROM tq_dept WHERE id = ? AND tenant_id = ? AND deleted = FALSE", Long.class, deptId, tenantId);
        return rows.isEmpty() ? null : rows.getFirst();
    }

    private void assertOrgRowWriteAllowed(ActorContext actor, long id) {
        if (TianquanDataScopeContext.currentQueryScope() == null) return;
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, create_user FROM tq_org WHERE id = ? AND tenant_id = ? AND deleted = FALSE", id, actor.tenantId());
        if (rows.isEmpty()) return;
        TianquanDataScopeContext.assertWriteAllowed(id, null, toLong(rows.getFirst().get("create_user")), null);
    }

    private void assertDeptRowWriteAllowed(ActorContext actor, long id) {
        if (TianquanDataScopeContext.currentQueryScope() == null) return;
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, org_id, create_user FROM tq_dept WHERE id = ? AND tenant_id = ? AND deleted = FALSE", id, actor.tenantId());
        if (rows.isEmpty()) return;
        Map<String, Object> r = rows.getFirst();
        TianquanDataScopeContext.assertWriteAllowed(toLong(r.get("org_id")), id, toLong(r.get("create_user")), null);
    }

    private void assertPositionRowWriteAllowed(ActorContext actor, long id) {
        if (TianquanDataScopeContext.currentQueryScope() == null) return;
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, dept_id, create_user FROM tq_position WHERE id = ? AND tenant_id = ? AND deleted = FALSE", id, actor.tenantId());
        if (rows.isEmpty()) return;
        Map<String, Object> r = rows.getFirst();
        Long deptId = toLong(r.get("dept_id"));
        TianquanDataScopeContext.assertWriteAllowed(lookupDeptOrgId(actor.tenantId(), deptId), deptId, toLong(r.get("create_user")), null);
    }

    private void assertStaffRowWriteAllowed(ActorContext actor, long id) {
        if (TianquanDataScopeContext.currentQueryScope() == null) return;
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, user_id, org_id, dept_id, create_user FROM tq_staff WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                id, actor.tenantId());
        if (rows.isEmpty()) return;
        Map<String, Object> r = rows.getFirst();
        Long rowUserId = toLong(r.get("user_id"));
        Long rowCreateUser = toLong(r.get("create_user"));
        Long ownerUser = rowUserId != null ? rowUserId : rowCreateUser;
        TianquanDataScopeContext.assertWriteAllowed(toLong(r.get("org_id")), toLong(r.get("dept_id")), ownerUser, null);
    }
}
