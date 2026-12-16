package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeContext;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeSqlHelper;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.AnnouncementGateway;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.rbac.RolePolicy;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcAnnouncementGateway implements AnnouncementGateway {

    private static final Set<String> VALID_CATEGORIES = Set.of("NOTICE", "SYSTEM", "POLICY", "ACTIVITY");
    private static final Set<String> VALID_PRIORITIES = Set.of("NORMAL", "IMPORTANT", "URGENT");

    private final JdbcTemplate jdbc;
    private final OperationLogGateway opLog;

    public JdbcAnnouncementGateway(JdbcTemplate jdbc, OperationLogGateway opLog) {
        this.jdbc = jdbc;
        this.opLog = opLog;
    }

    @Override
    public TianquanPageData<Map<String, Object>> pageAnnouncements(
            ActorContext actor, String title, String category, String status, TianquanPageQuery pageQuery) {
        requireAnnouncementPagePermission(actor);
        StringBuilder where = new StringBuilder("FROM tq_announcement WHERE deleted = FALSE AND tenant_id = ? ");
        List<Object> params = new ArrayList<>();
        params.add(actor.tenantId());
        TianquanDataScopeSqlHelper.appendReadPredicate(
                where, params, TianquanDataScopeSqlHelper.SqlColumns.withNumericCreator("", "create_user"));

        if (title != null && !title.isBlank()) {
            where.append("AND LOWER(title) LIKE ? ");
            params.add("%" + title.trim().toLowerCase(Locale.ROOT) + "%");
        }
        if (category != null && !category.isBlank()) {
            where.append("AND category = ? ");
            params.add(category.trim().toUpperCase(Locale.ROOT));
        }
        if (status != null && !status.isBlank()) {
            where.append("AND status = ? ");
            params.add(status.trim().toUpperCase(Locale.ROOT));
        }

        Long totalObj = jdbc.queryForObject("SELECT COUNT(*) " + where, Long.class, params.toArray());
        long total = totalObj == null ? 0L : totalObj;

        List<Object> pageParams = new ArrayList<>(params);
        pageParams.add(pageQuery.pageSize());
        pageParams.add(pageQuery.offset());

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, title, category, priority, pinned, summary, content, status, "
                        + "publish_time, expire_time, publisher_name, create_time, update_time "
                        + where
                        + "ORDER BY pinned DESC, COALESCE(publish_time, update_time) DESC, id DESC LIMIT ? OFFSET ?",
                pageParams.toArray());

        List<Map<String, Object>> records = new ArrayList<>(rows.size());
        Instant now = Instant.now();
        for (Map<String, Object> r : rows) {
            records.add(toAnnouncementMap(r, now));
        }
        return TianquanPageData.of(records, total, pageQuery);
    }

    @Override
    public Map<String, Object> createAnnouncement(ActorContext actor, Map<String, Object> body) {
        requireAnnouncementPagePermission(actor);
        String title = requireText(body, "title", "公告标题不能为空");
        String category = normalizeEnum(strOrDefault(body.get("category"), "NOTICE"), VALID_CATEGORIES, "NOTICE");
        String priority = normalizeEnum(strOrDefault(body.get("priority"), "NORMAL"), VALID_PRIORITIES, "NORMAL");
        boolean pinned = Boolean.TRUE.equals(body.get("pinned"));
        String content = requireText(body, "content", "公告正文不能为空");
        String summary = buildSummary(str(body.get("summary")), content);
        boolean publishNow = "PUBLISHED".equalsIgnoreCase(str(body.get("status"))) || Boolean.TRUE.equals(body.get("publishNow"));

        Instant now = Instant.now();
        Instant expireInst = parseExpireTime(body.get("expireTime"), now);
        Timestamp publishTs = publishNow ? Timestamp.from(now) : null;
        Timestamp expireTs = expireInst == null ? null : Timestamp.from(expireInst);
        String effStatus = publishNow ? "PUBLISHED" : "DRAFT";
        String publisherName = publishNow ? resolvePublisherName(actor) : "";

        Long effOrgId = actor.orgId() != null ? actor.orgId() : TianquanDataScopeContext.currentOrgId();
        Long effDeptId = TianquanDataScopeContext.currentDeptId();
        TianquanDataScopeContext.assertWriteAllowed(effOrgId, effDeptId, actor.userId(), actor.username());

        long id = insertReturningId(jdbc,
                "INSERT INTO tq_announcement (tenant_id, org_id, dept_id, title, category, priority, pinned, summary, content, status, publish_time, expire_time, publisher_name, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), effOrgId, effDeptId, title, category, priority, pinned, summary, content, effStatus,
                publishTs, expireTs, publisherName, actor.userId(), actor.userId());

        opLog.record(actor, "IAM_ANNOUNCEMENT", "tianquan", publishNow ? "ANNOUNCEMENT_CREATE_PUBLISH" : "ANNOUNCEMENT_CREATE", "SUCCESS",
                Map.of("announcementId", id, "title", title, "category", category, "priority", priority, "status", effStatus));
        return requireById(actor.tenantId(), id);
    }

    @Override
    public Map<String, Object> updateAnnouncement(ActorContext actor, long id, Map<String, Object> body) {
        requireAnnouncementPagePermission(actor);
        Map<String, Object> existing = requireRow(actor.tenantId(), id);
        assertAnnouncementWriteScope(existing);
        String title = requireText(body, "title", "公告标题不能为空");
        String category = normalizeEnum(strOrDefault(body.get("category"), str(existing.get("category"))), VALID_CATEGORIES, "NOTICE");
        String priority = normalizeEnum(strOrDefault(body.get("priority"), str(existing.get("priority"))), VALID_PRIORITIES, "NORMAL");
        boolean pinned = body.containsKey("pinned") ? Boolean.TRUE.equals(body.get("pinned")) : Boolean.TRUE.equals(existing.get("pinned"));
        String content = requireText(body, "content", "公告正文不能为空");
        String summary = buildSummary(str(body.get("summary")), content);

        Instant baseFrom = toInstantOrNull(existing.get("publish_time"));
        Instant expireInst = parseExpireTime(body.get("expireTime"), baseFrom != null ? baseFrom : Instant.now());
        Timestamp expireTs = expireInst == null ? null : Timestamp.from(expireInst);

        boolean publishNow = Boolean.TRUE.equals(body.get("publishNow"))
                || ("PUBLISHED".equalsIgnoreCase(str(body.get("status"))) && !"PUBLISHED".equalsIgnoreCase(str(existing.get("status"))));
        String nextStatus = publishNow ? "PUBLISHED" : str(existing.get("status"));
        Timestamp nextPublishTs = publishNow
                ? Timestamp.from(Instant.now())
                : (existing.get("publish_time") instanceof Timestamp ts ? ts : (baseFrom != null ? Timestamp.from(baseFrom) : null));
        String publisherName = publishNow ? resolvePublisherName(actor) : str(existing.get("publisher_name"));

        jdbc.update(
                "UPDATE tq_announcement SET title = ?, category = ?, priority = ?, pinned = ?, summary = ?, content = ?, "
                        + "status = ?, publish_time = ?, expire_time = ?, publisher_name = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                title, category, priority, pinned, summary, content,
                nextStatus, nextPublishTs, expireTs, publisherName, actor.userId(), id, actor.tenantId());

        opLog.record(actor, "IAM_ANNOUNCEMENT", "tianquan", "ANNOUNCEMENT_UPDATE", "SUCCESS",
                Map.of("announcementId", id, "title", title, "status", nextStatus, "pinned", pinned));
        return requireById(actor.tenantId(), id);
    }

    @Override
    public Map<String, Object> publishAnnouncement(ActorContext actor, long id) {
        requireAnnouncementPagePermission(actor);
        Map<String, Object> existing = requireRow(actor.tenantId(), id);
        assertAnnouncementWriteScope(existing);
        Instant now = Instant.now();
        Instant expireInst = toInstantOrNull(existing.get("expire_time"));
        if (expireInst != null && !expireInst.isAfter(now)) {
            throw TianquanBizException.badRequest("该公告失效时间已过，请先调整失效时间后再发布");
        }
        String publisherName = resolvePublisherName(actor);
        jdbc.update(
                "UPDATE tq_announcement SET status = 'PUBLISHED', publish_time = CURRENT_TIMESTAMP, publisher_name = ?, "
                        + "update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                publisherName, actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ANNOUNCEMENT", "tianquan", "ANNOUNCEMENT_PUBLISH", "SUCCESS",
                Map.of("announcementId", id, "title", str(existing.get("title"))));
        return requireById(actor.tenantId(), id);
    }

    @Override
    public Map<String, Object> archiveAnnouncement(ActorContext actor, long id) {
        requireAnnouncementPagePermission(actor);
        Map<String, Object> existing = requireRow(actor.tenantId(), id);
        assertAnnouncementWriteScope(existing);
        jdbc.update(
                "UPDATE tq_announcement SET status = 'ARCHIVED', update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ANNOUNCEMENT", "tianquan", "ANNOUNCEMENT_ARCHIVE", "SUCCESS",
                Map.of("announcementId", id, "title", str(existing.get("title"))));
        return requireById(actor.tenantId(), id);
    }

    @Override
    public void deleteAnnouncement(ActorContext actor, long id) {
        requireAnnouncementPagePermission(actor);
        Map<String, Object> existing = requireRow(actor.tenantId(), id);
        assertAnnouncementWriteScope(existing);
        jdbc.update(
                "UPDATE tq_announcement SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ANNOUNCEMENT", "tianquan", "ANNOUNCEMENT_DELETE", "SUCCESS",
                Map.of("announcementId", id, "title", str(existing.get("title"))));
    }

    @Override
    public Map<String, Object> listPortalAnnouncements(ActorContext actor, int limit) {
        int safeLimit = Math.max(1, Math.min(20, limit));
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, title, category, priority, pinned, summary, content, status, "
                        + "publish_time, expire_time, publisher_name, create_time, update_time "
                        + "FROM tq_announcement "
                        + "WHERE deleted = FALSE AND tenant_id = ? AND status = 'PUBLISHED' "
                        + "AND (expire_time IS NULL OR expire_time > CURRENT_TIMESTAMP) "
                        + "ORDER BY pinned DESC, publish_time DESC, id DESC LIMIT ?",
                actor.tenantId(), safeLimit);
        Instant now = Instant.now();
        List<Map<String, Object>> items = new ArrayList<>(rows.size());
        for (Map<String, Object> r : rows) {
            items.add(toAnnouncementMap(r, now));
        }
        Long totalObj = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_announcement WHERE deleted = FALSE AND tenant_id = ? AND status = 'PUBLISHED' "
                        + "AND (expire_time IS NULL OR expire_time > CURRENT_TIMESTAMP)",
                Long.class, actor.tenantId());
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("items", items);
        res.put("total", totalObj == null ? 0L : totalObj);
        res.put("canManage", hasAnnouncementPagePermission(actor));
        return res;
    }

    private void requireAnnouncementPagePermission(ActorContext actor) {
        if (!hasAnnouncementPagePermission(actor)) {
            throw TianquanBizException.forbidden("当前账号无企业公告管理权限");
        }
    }

    private boolean hasAnnouncementPagePermission(ActorContext actor) {
        if (actor.superAdmin()) return true;
        if (actor.staffId() == null) return false;
        Map<Long, List<Long>> parentsMap = new HashMap<>();
        for (Map<String, Object> p : jdbc.queryForList("SELECT role_id, parent_role_id FROM tq_role_inheritance")) {
            parentsMap.computeIfAbsent(((Number) p.get("role_id")).longValue(), k -> new ArrayList<>())
                    .add(((Number) p.get("parent_role_id")).longValue());
        }
        Set<Long> effectiveRoleIds = new LinkedHashSet<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT r.id FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id WHERE sr.staff_id = ? AND r.deleted = FALSE",
                actor.staffId())) {
            long rid = ((Number) r.get("id")).longValue();
            effectiveRoleIds.add(rid);
            effectiveRoleIds.addAll(RolePolicy.collectAncestors(rid, parentsMap));
        }
        if (effectiveRoleIds.isEmpty()) return false;
        for (Long rid : effectiveRoleIds) {
            Integer cnt = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM tq_role_menu_grant mg JOIN tq_resource_menu m ON m.id = mg.menu_id "
                            + "WHERE mg.role_id = ? AND m.deleted = FALSE AND m.code = 'tianquan.page.announcements'",
                    Integer.class, rid);
            if (cnt != null && cnt > 0) return true;
        }
        return false;
    }

    private String resolvePublisherName(ActorContext actor) {
        if (actor.userId() != null) {
            List<String> names = jdbc.queryForList("SELECT real_name FROM tq_user WHERE id = ?", String.class, actor.userId());
            if (!names.isEmpty() && names.getFirst() != null && !names.getFirst().isBlank()) {
                return names.getFirst().trim();
            }
        }
        return strOrDefault(actor.username(), "管理员");
    }

    private Instant parseExpireTime(Object raw, Instant mustAfter) {
        if (raw == null || str(raw).isEmpty()) return null;
        Instant inst = toInstantOrNull(raw);
        if (inst != null && mustAfter != null && !inst.isAfter(mustAfter)) {
            throw TianquanBizException.badRequest("公告失效时间必须晚于当前/发布时间");
        }
        return inst;
    }

    private String normalizeEnum(String val, Set<String> allowed, String fallback) {
        String up = val == null ? "" : val.trim().toUpperCase(Locale.ROOT);
        return allowed.contains(up) ? up : fallback;
    }

    private String buildSummary(String rawSummary, String content) {
        if (rawSummary != null && !rawSummary.isBlank()) {
            String trimmed = rawSummary.trim();
            return trimmed.length() <= 240 ? trimmed : trimmed.substring(0, 240);
        }
        String compact = content.replaceAll("\\s+", " ").trim();
        return compact.length() <= 140 ? compact : compact.substring(0, 140) + "...";
    }

    private Map<String, Object> requireRow(long tenantId, long id) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, org_id, dept_id, create_user, title, category, priority, pinned, summary, content, status, "
                        + "publish_time, expire_time, publisher_name, create_time, update_time "
                        + "FROM tq_announcement WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                id, tenantId);
        if (rows.isEmpty()) throw TianquanBizException.notFound("企业公告不存在");
        return rows.getFirst();
    }

    private void assertAnnouncementWriteScope(Map<String, Object> existing) {
        TianquanDataScopeContext.assertWriteAllowed(
                toLong(existing.get("org_id")),
                toLong(existing.get("dept_id")),
                toLong(existing.get("create_user")),
                null
        );
    }

    private Map<String, Object> requireById(long tenantId, long id) {
        return toAnnouncementMap(requireRow(tenantId, id), Instant.now());
    }

    private Map<String, Object> toAnnouncementMap(Map<String, Object> r, Instant now) {
        Instant expireInst = toInstantOrNull(r.get("expire_time"));
        String rawStatus = str(r.get("status"));
        boolean expired = "PUBLISHED".equals(rawStatus) && expireInst != null && !expireInst.isAfter(now);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.get("id"));
        m.put("tenantId", r.get("tenant_id"));
        m.put("title", str(r.get("title")));
        m.put("category", str(r.get("category")));
        m.put("priority", str(r.get("priority")));
        m.put("pinned", Boolean.TRUE.equals(r.get("pinned")));
        m.put("summary", str(r.get("summary")));
        m.put("content", str(r.get("content")));
        m.put("status", rawStatus);
        m.put("effectiveStatus", expired ? "EXPIRED" : rawStatus);
        m.put("publisherName", str(r.get("publisher_name")));
        m.put("publishTime", isoUtc(r.get("publish_time")));
        m.put("expireTime", isoUtc(r.get("expire_time")));
        m.put("createdAt", isoUtc(r.get("create_time")));
        m.put("updatedAt", isoUtc(r.get("update_time")));
        return m;
    }
}
