package top.egon.cola.platform.tianquan.auth.starter.datascope;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;

/**
 * Parameterized JDBC SQL predicate builder for services that query PostgreSQL via {@code JdbcTemplate}
 * or {@code NamedParameterJdbcTemplate} rather than MyBatis-Plus {@code EgonModel}.
 *
 * <p>All values are bound as JDBC parameters (never string-concatenated into SQL).</p>
 */
public final class TianquanDataScopeSqlHelper {

    private TianquanDataScopeSqlHelper() {
    }

    /**
     * Column descriptor for a table participating in JDBC DataScope filtering.
     * Any column name may be {@code null} if that table does not have that column.
     */
    public record SqlColumns(
            String orgColumn,
            String deptColumn,
            String numericUserIdColumn,
            String stringUserIdColumn
    ) {
        public static SqlColumns standard(String tableAlias) {
            String p = prefix(tableAlias);
            return new SqlColumns(p + "org_id", p + "dept_id", null, p + "create_user_id");
        }

        public static SqlColumns withNumericCreator(String tableAlias, String creatorCol) {
            String p = prefix(tableAlias);
            return new SqlColumns(p + "org_id", p + "dept_id", p + creatorCol, null);
        }

        public static SqlColumns custom(String orgCol, String deptCol, String numericUserCol, String stringUserCol) {
            return new SqlColumns(orgCol, deptCol, numericUserCol, stringUserCol);
        }

        private static String prefix(String alias) {
            return (alias == null || alias.isBlank()) ? "" : alias.trim() + ".";
        }
    }

    /**
     * Appends a positional ({@code ?}) {@code AND (...)} predicate for the active {@code queryScope}.
     * No-op when no active DataScope is bound or when {@code queryScope.all()} is {@code true}.
     */
    public static void appendReadPredicate(StringBuilder where, List<Object> params, SqlColumns cols) {
        TianquanDataScopeContext.Binding binding = TianquanDataScopeContext.current();
        if (binding == null || !binding.active() || binding.unscoped()) {
            return;
        }
        appendScopePredicate(where, params, cols, binding.queryScope(), binding.actor());
    }

    /**
     * Appends a positional ({@code ?}) {@code AND (...)} predicate for a specific compiled scope.
     */
    public static void appendScopePredicate(
            StringBuilder where,
            List<Object> params,
            SqlColumns cols,
            TianquanCompiledScopeVO scope,
            TianquanMeDataScopeVO actor
    ) {
        if (scope == null || scope.all()) {
            return;
        }
        if (scope.deny()) {
            where.append(" AND 1 = 0 ");
            return;
        }
        List<String> branches = new ArrayList<>(4);
        if (!scope.selfOnly()) {
            if (cols.orgColumn() != null && !cols.orgColumn().isBlank() && !scope.orgIds().isEmpty()) {
                branches.add(buildPositionalIn(cols.orgColumn(), scope.orgIds(), params));
            }
            if (cols.deptColumn() != null && !cols.deptColumn().isBlank() && !scope.deptIds().isEmpty()) {
                branches.add(buildPositionalIn(cols.deptColumn(), scope.deptIds(), params));
            }
        }
        Long actorUserId = actor == null ? null : actor.userId();
        if (cols.numericUserIdColumn() != null && !cols.numericUserIdColumn().isBlank() && actorUserId != null && actorUserId > 0L) {
            branches.add(cols.numericUserIdColumn() + " = ?");
            params.add(actorUserId);
        }
        if (cols.stringUserIdColumn() != null && !cols.stringUserIdColumn().isBlank()) {
            Set<String> selfIds = TianquanDataScopeContext.currentSelfIdentifiers();
            if (!selfIds.isEmpty()) {
                branches.add(buildPositionalInStrings(cols.stringUserIdColumn(), selfIds, params));
            }
        }
        if (branches.isEmpty()) {
            where.append(" AND 1 = 0 ");
            return;
        }
        where.append(" AND (").append(String.join(" OR ", branches)).append(") ");
    }

    /**
     * Appends a named-parameter ({@code :ds_*}) {@code AND (...)} predicate for {@code NamedParameterJdbcTemplate}.
     */
    public static void appendNamedReadPredicate(
            StringBuilder where,
            Map<String, Object> params,
            SqlColumns cols,
            String paramPrefix
    ) {
        TianquanDataScopeContext.Binding binding = TianquanDataScopeContext.current();
        if (binding == null || !binding.active() || binding.unscoped()) {
            return;
        }
        TianquanCompiledScopeVO scope = binding.queryScope();
        if (scope == null || scope.all()) {
            return;
        }
        if (scope.deny()) {
            where.append(" AND 1 = 0 ");
            return;
        }
        String pfx = (paramPrefix == null || paramPrefix.isBlank()) ? "ds" : paramPrefix.trim();
        List<String> branches = new ArrayList<>(4);
        if (!scope.selfOnly()) {
            if (cols.orgColumn() != null && !cols.orgColumn().isBlank() && !scope.orgIds().isEmpty()) {
                String key = pfx + "_orgIds";
                branches.add(cols.orgColumn() + " IN (:" + key + ")");
                params.put(key, scope.orgIds());
            }
            if (cols.deptColumn() != null && !cols.deptColumn().isBlank() && !scope.deptIds().isEmpty()) {
                String key = pfx + "_deptIds";
                branches.add(cols.deptColumn() + " IN (:" + key + ")");
                params.put(key, scope.deptIds());
            }
        }
        Long actorUserId = binding.actor() == null ? null : binding.actor().userId();
        if (cols.numericUserIdColumn() != null && !cols.numericUserIdColumn().isBlank() && actorUserId != null && actorUserId > 0L) {
            String key = pfx + "_actorUserId";
            branches.add(cols.numericUserIdColumn() + " = :" + key);
            params.put(key, actorUserId);
        }
        if (cols.stringUserIdColumn() != null && !cols.stringUserIdColumn().isBlank()) {
            Set<String> selfIds = TianquanDataScopeContext.currentSelfIdentifiers();
            if (!selfIds.isEmpty()) {
                String key = pfx + "_selfUserIds";
                branches.add(cols.stringUserIdColumn() + " IN (:" + key + ")");
                params.put(key, new ArrayList<>(selfIds));
            }
        }
        if (branches.isEmpty()) {
            where.append(" AND 1 = 0 ");
            return;
        }
        where.append(" AND (").append(String.join(" OR ", branches)).append(") ");
    }

    /**
     * Resolves the {@code create_user_id} string to stamp on new JDBC rows.
     */
    public static String currentCreateUserId(String fallback) {
        TianquanMeDataScopeVO actor = TianquanDataScopeContext.currentActor();
        if (actor != null && actor.username() != null && !actor.username().isBlank()) {
            return actor.username();
        }
        if (actor != null && actor.userId() != null) {
            return String.valueOf(actor.userId());
        }
        return fallback == null ? "" : fallback;
    }

    private static String buildPositionalIn(String column, List<Long> ids, List<Object> params) {
        if (ids.size() == 1) {
            params.add(ids.getFirst());
            return column + " = ?";
        }
        StringJoiner placeholders = new StringJoiner(", ");
        for (Long id : ids) {
            placeholders.add("?");
            params.add(id);
        }
        return column + " IN (" + placeholders + ")";
    }

    private static String buildPositionalInStrings(String column, Set<String> values, List<Object> params) {
        if (values.size() == 1) {
            params.add(values.iterator().next());
            return column + " = ?";
        }
        StringJoiner placeholders = new StringJoiner(", ");
        for (String v : values) {
            placeholders.add("?");
            params.add(v);
        }
        return column + " IN (" + placeholders + ")";
    }
}
