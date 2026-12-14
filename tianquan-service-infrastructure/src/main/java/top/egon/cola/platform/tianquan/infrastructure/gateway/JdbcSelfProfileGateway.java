package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.SelfProfileGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcSelfProfileGateway implements SelfProfileGateway {

    private static final Set<String> ALLOWED_GENDERS = Set.of("MALE", "FEMALE", "UNDISCLOSED");
    private static final Set<String> ALLOWED_DOC_TYPES = Set.of(
            "CITIZENSHIP", "PERMANENT_RESIDENT", "GREEN_CARD", "WORK_VISA", "OTHER"
    );

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final JdbcPermissionEvaluator permissionEvaluator;
    private final OperationLogGateway opLog;

    public JdbcSelfProfileGateway(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            JdbcPermissionEvaluator permissionEvaluator,
            OperationLogGateway opLog
    ) {
        this.jdbc = jdbc;
        this.json = json;
        this.permissionEvaluator = permissionEvaluator;
        this.opLog = opLog;
    }

    @Override
    public Map<String, Object> loadMyProfile(ActorContext actor) {
        permissionEvaluator.requireMenuPermission(actor, "portal.page.profile", "当前账号无权访问个人资料");
        if (actor.userId() == null) {
            throw TianquanBizException.unauthorized("无效的用户会话");
        }
        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT id, username, display_name, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards "
                        + "FROM tq_user WHERE id = ? AND deleted = FALSE",
                actor.userId());
        if (users.isEmpty()) {
            throw TianquanBizException.notFound("当前用户不存在");
        }
        Map<String, Object> u = users.getFirst();
        String realName = str(u.get("real_name"));
        String displayName = str(u.get("display_name"));
        if (displayName.isEmpty()) displayName = realName.isEmpty() ? str(u.get("username")) : realName;

        // Intentionally omit internal subject, tenantId, and role/permission context
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("username", str(u.get("username")));
        out.put("displayName", displayName);
        out.put("realName", realName);
        out.put("avatarUrl", str(u.get("avatar_url")));
        out.put("gender", strOrDefault(u.get("gender"), "UNDISCLOSED"));
        out.put("ethnicity", str(u.get("ethnicity")));
        out.put("mobile", str(u.get("mobile")));
        out.put("email", str(u.get("email")));
        out.put("bankCards", normalizeBankCardsForRead(json.parseMapList(u.get("bank_cards"))));
        out.put("identityDocs", normalizeIdentityDocsForRead(json.parseMapList(u.get("identity_docs"))));
        out.put("staff", loadSelfStaff(actor));
        return out;
    }

    @Override
    @SuppressWarnings("unchecked")
    public Map<String, Object> updateMyProfile(ActorContext actor, Map<String, Object> body) {
        permissionEvaluator.requireMenuPermission(actor, "portal.page.profile", "当前账号无权访问个人资料");
        permissionEvaluator.requireActionPermission(actor, "portal:profile:edit", "当前账号无权修改个人资料");
        if (actor.userId() == null) {
            throw TianquanBizException.unauthorized("无效的用户会话");
        }
        Map<String, Object> safeBody = body == null ? Map.of() : body;

        List<Map<String, Object>> existingRows = jdbc.queryForList(
                "SELECT display_name, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards "
                        + "FROM tq_user WHERE id = ? AND deleted = FALSE",
                actor.userId());
        if (existingRows.isEmpty()) {
            throw TianquanBizException.notFound("当前用户不存在");
        }
        Map<String, Object> existing = existingRows.getFirst();

        String displayName = safeBody.containsKey("displayName")
                ? str(safeBody.get("displayName"))
                : strOrDefault(existing.get("display_name"), str(existing.get("real_name")));
        String realName = safeBody.containsKey("realName")
                ? str(safeBody.get("realName"))
                : str(existing.get("real_name"));
        if (displayName.isEmpty()) {
            throw TianquanBizException.badRequest("显示名称不能为空");
        }
        if (realName.isEmpty()) {
            realName = displayName;
        }
        String gender = safeBody.containsKey("gender")
                ? strOrDefault(safeBody.get("gender"), "UNDISCLOSED")
                : strOrDefault(existing.get("gender"), "UNDISCLOSED");
        if (!ALLOWED_GENDERS.contains(gender)) {
            throw TianquanBizException.badRequest("无效的性别选项: " + gender);
        }
        String ethnicity = safeBody.containsKey("ethnicity") ? str(safeBody.get("ethnicity")) : str(existing.get("ethnicity"));
        String mobile = safeBody.containsKey("mobile") ? str(safeBody.get("mobile")) : str(existing.get("mobile"));
        String email = safeBody.containsKey("email") ? str(safeBody.get("email")) : str(existing.get("email"));
        String avatarUrl = safeBody.containsKey("avatarUrl") ? str(safeBody.get("avatarUrl")) : str(existing.get("avatar_url"));

        List<Map<String, Object>> bankCards = safeBody.containsKey("bankCards")
                ? validateAndNormalizeBankCards(safeBody.get("bankCards"))
                : json.parseMapList(existing.get("bank_cards"));
        List<Map<String, Object>> identityDocs = safeBody.containsKey("identityDocs")
                ? validateAndNormalizeIdentityDocs(safeBody.get("identityDocs"))
                : json.parseMapList(existing.get("identity_docs"));

        jdbc.update(
                "UPDATE tq_user SET display_name = ?, real_name = ?, avatar_url = ?, gender = ?, ethnicity = ?, "
                        + "mobile = ?, email = ?, bank_cards = ?, identity_docs = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND deleted = FALSE",
                displayName, realName, avatarUrl, gender, ethnicity,
                mobile, email, json.toJson(bankCards, "[]"), json.toJson(identityDocs, "[]"),
                actor.userId(), actor.userId()
        );

        // Self-service updates to own staff career profile (bio, workExperiences, educationExperiences, resumes only)
        if (actor.staffId() != null) {
            boolean hasStaffPatch = safeBody.containsKey("bio")
                    || safeBody.containsKey("workExperiences")
                    || safeBody.containsKey("educationExperiences")
                    || safeBody.containsKey("resumes")
                    || safeBody.get("staff") instanceof Map<?, ?>;
            if (hasStaffPatch) {
                Map<String, Object> staffPatch = safeBody.get("staff") instanceof Map<?, ?> m
                        ? (Map<String, Object>) m
                        : safeBody;
                List<Map<String, Object>> stRows = jdbc.queryForList(
                        "SELECT bio, work_experiences, education_experiences, resumes FROM tq_staff "
                                + "WHERE id = ? AND tenant_id = ? AND user_id = ? AND deleted = FALSE",
                        actor.staffId(), actor.tenantId(), actor.userId());
                if (!stRows.isEmpty()) {
                    Map<String, Object> st = stRows.getFirst();
                    String bio = staffPatch.containsKey("bio") ? str(staffPatch.get("bio")) : str(st.get("bio"));
                    Object work = staffPatch.containsKey("workExperiences")
                            ? staffPatch.get("workExperiences")
                            : json.parseMapList(st.get("work_experiences"));
                    Object edu = staffPatch.containsKey("educationExperiences")
                            ? staffPatch.get("educationExperiences")
                            : json.parseMapList(st.get("education_experiences"));
                    Object resumes = staffPatch.containsKey("resumes")
                            ? staffPatch.get("resumes")
                            : json.parseMapList(st.get("resumes"));
                    jdbc.update(
                            "UPDATE tq_staff SET bio = ?, work_experiences = ?, education_experiences = ?, resumes = ?, "
                                    + "update_user = ?, update_time = CURRENT_TIMESTAMP "
                                    + "WHERE id = ? AND tenant_id = ? AND user_id = ? AND deleted = FALSE",
                            bio,
                            json.toJson(work, "[]"),
                            json.toJson(edu, "[]"),
                            json.toJson(resumes, "[]"),
                            actor.userId(),
                            actor.staffId(),
                            actor.tenantId(),
                            actor.userId()
                    );
                }
            }
        }

        opLog.record(actor, "SELF_PROFILE", "tianquan", "SELF_PROFILE_UPDATE", "SUCCESS",
                Map.of("userId", actor.userId(), "displayName", displayName));
        return loadMyProfile(actor);
    }

    private Map<String, Object> loadSelfStaff(ActorContext actor) {
        if (actor.staffId() == null) return null;
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT s.emp_no, s.status, s.hire_date, s.bio, s.org_id, s.dept_id, s.position_id, s.extra_dept_ids, "
                        + "s.work_experiences, s.education_experiences, s.resumes "
                        + "FROM tq_staff s "
                        + "WHERE s.id = ? AND s.tenant_id = ? AND s.user_id = ? AND s.deleted = FALSE",
                actor.staffId(), actor.tenantId(), actor.userId());
        if (rows.isEmpty()) return null;
        Map<String, Object> r = rows.getFirst();
        String orgName = "";
        if (r.get("org_id") instanceof Number orgNum) {
            List<String> names = jdbc.queryForList(
                    "SELECT name FROM tq_org WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                    String.class, orgNum.longValue(), actor.tenantId());
            if (!names.isEmpty()) orgName = str(names.getFirst());
        }
        String deptName = "";
        if (r.get("dept_id") instanceof Number deptNum) {
            List<String> names = jdbc.queryForList(
                    "SELECT name FROM tq_dept WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                    String.class, deptNum.longValue(), actor.tenantId());
            if (!names.isEmpty()) deptName = str(names.getFirst());
        }
        String positionName = "";
        String sequence = "";
        String grade = "";
        if (r.get("position_id") instanceof Number posNum) {
            List<Map<String, Object>> posRows = jdbc.queryForList(
                    "SELECT name, sequence, grade FROM tq_position WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                    posNum.longValue(), actor.tenantId());
            if (!posRows.isEmpty()) {
                positionName = str(posRows.getFirst().get("name"));
                sequence = str(posRows.getFirst().get("sequence"));
                grade = str(posRows.getFirst().get("grade"));
            }
        }
        List<Long> extraDeptIds = json.parseLongList(r.get("extra_dept_ids"));
        List<String> extraDeptNames = new ArrayList<>();
        for (Long did : extraDeptIds) {
            List<String> names = jdbc.queryForList(
                    "SELECT name FROM tq_dept WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                    String.class, did, actor.tenantId());
            if (!names.isEmpty()) extraDeptNames.add(names.getFirst());
        }

        // Only objective employment info + self-managed career history (NO roles/permissions)
        Map<String, Object> staff = new LinkedHashMap<>();
        staff.put("empNo", str(r.get("emp_no")));
        staff.put("status", strOrDefault(r.get("status"), "ACTIVE"));
        staff.put("hireDate", str(r.get("hire_date")));
        staff.put("orgName", orgName);
        staff.put("deptName", deptName);
        staff.put("extraDepts", extraDeptNames);
        staff.put("positionName", positionName);
        staff.put("sequence", sequence);
        staff.put("grade", grade);
        staff.put("bio", str(r.get("bio")));
        staff.put("workExperiences", json.parseMapList(r.get("work_experiences")));
        staff.put("educationExperiences", json.parseMapList(r.get("education_experiences")));
        staff.put("resumes", json.parseMapList(r.get("resumes")));
        return staff;
    }

    private List<Map<String, Object>> normalizeBankCardsForRead(List<Map<String, Object>> raw) {
        List<Map<String, Object>> out = new ArrayList<>(raw.size());
        for (Map<String, Object> item : raw) {
            Map<String, Object> m = new LinkedHashMap<>(item);
            m.putIfAbsent("usage", "");
            m.putIfAbsent("currency", "CNY");
            m.putIfAbsent("accountHolder", "");
            m.putIfAbsent("note", "");
            m.putIfAbsent("attachments", List.of());
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> normalizeIdentityDocsForRead(List<Map<String, Object>> raw) {
        List<Map<String, Object>> out = new ArrayList<>(raw.size());
        for (Map<String, Object> item : raw) {
            Map<String, Object> m = new LinkedHashMap<>(item);
            String docType = str(m.get("docType"));
            if (docType.isEmpty()) {
                docType = mapLegacyDocType(str(m.get("nationalityType")));
            }
            m.put("docType", docType);
            m.putIfAbsent("validFrom", "");
            m.putIfAbsent("validUntil", "");
            m.putIfAbsent("attachments", List.of());
            out.add(m);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> validateAndNormalizeBankCards(Object raw) {
        if (!(raw instanceof List<?> list)) return List.of();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object elem : list) {
            if (!(elem instanceof Map<?, ?> rawMap)) continue;
            Map<String, Object> m = (Map<String, Object>) rawMap;
            String bankName = str(m.get("bankName"));
            String cardNo = str(m.get("cardNo")).replaceAll("\\s+", "");
            if (bankName.isEmpty() || cardNo.isEmpty()) {
                throw TianquanBizException.badRequest("银行卡的开户行和卡号不能为空");
            }
            Map<String, Object> clean = new LinkedHashMap<>();
            clean.put("bankName", bankName);
            clean.put("cardNo", cardNo);
            clean.put("accountHolder", str(m.get("accountHolder")));
            clean.put("usage", str(m.get("usage")));
            clean.put("currency", strOrDefault(m.get("currency"), "CNY"));
            clean.put("note", str(m.get("note")));
            clean.put("attachments", m.get("attachments") instanceof List<?> atts ? atts : List.of());
            out.add(clean);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> validateAndNormalizeIdentityDocs(Object raw) {
        if (!(raw instanceof List<?> list)) return List.of();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object elem : list) {
            if (!(elem instanceof Map<?, ?> rawMap)) continue;
            Map<String, Object> m = (Map<String, Object>) rawMap;
            String country = str(m.get("country"));
            if (country.isEmpty()) {
                throw TianquanBizException.badRequest("证件的国家 / 签发地不能为空");
            }
            String docType = str(m.get("docType"));
            if (docType.isEmpty()) {
                docType = mapLegacyDocType(str(m.get("nationalityType")));
            }
            if (!ALLOWED_DOC_TYPES.contains(docType)) {
                throw TianquanBizException.badRequest("不支持的证件类型枚举: " + docType);
            }
            String validFrom = str(m.get("validFrom"));
            String validUntil = str(m.get("validUntil"));
            if (!validFrom.isEmpty() && !validUntil.isEmpty() && validFrom.compareTo(validUntil) > 0) {
                throw TianquanBizException.badRequest("证件有效期的起始日期不能晚于截止日期");
            }
            Map<String, Object> clean = new LinkedHashMap<>();
            clean.put("country", country);
            clean.put("docType", docType);
            clean.put("idCardNo", str(m.get("idCardNo")));
            clean.put("passportNo", str(m.get("passportNo")));
            clean.put("driverLicenseNo", str(m.get("driverLicenseNo")));
            clean.put("validFrom", validFrom);
            clean.put("validUntil", validUntil);
            clean.put("note", str(m.get("note")));
            clean.put("attachments", m.get("attachments") instanceof List<?> atts ? atts : List.of());
            out.add(clean);
        }
        return out;
    }

    private String mapLegacyDocType(String legacy) {
        if (legacy == null || legacy.isBlank()) return "CITIZENSHIP";
        String s = legacy.trim();
        if (s.contains("绿卡")) return "GREEN_CARD";
        if (s.contains("永居")) return "PERMANENT_RESIDENT";
        if (s.contains("签证") || s.contains("居留")) return "WORK_VISA";
        if (s.contains("国籍")) return "CITIZENSHIP";
        return "OTHER";
    }
}
