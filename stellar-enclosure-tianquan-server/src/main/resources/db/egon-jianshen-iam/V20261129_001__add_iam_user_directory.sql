ALTER TABLE public.rbac3_user
    ADD COLUMN employee_no varchar(16),
    ADD COLUMN real_name varchar(128),
    ADD COLUMN display_name varchar(128),
    ADD COLUMN email varchar(254),
    ADD COLUMN gender varchar(16),
    ADD CONSTRAINT ck_rbac3_user_gender CHECK (gender IN ('MALE', 'FEMALE', 'UNDISCLOSED'));

ALTER TABLE public.rbac3_user_role_assignment
    ADD COLUMN grantor_user_id bigint,
    ADD COLUMN grantor_display_name varchar(128),
    ADD COLUMN granted_at timestamptz(6);

CREATE TABLE jianshen_iam.employee_number_rule (
    tenant_id bigint PRIMARY KEY CHECK (tenant_id > 0),
    prefix_rule varchar(48) NOT NULL DEFAULT 'YG{YY}',
    sequence_digits smallint NOT NULL DEFAULT 6 CHECK (sequence_digits BETWEEN 1 AND 16),
    next_sequence bigint NOT NULL DEFAULT 1 CHECK (next_sequence BETWEEN 1 AND 10000000000000000),
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    CONSTRAINT ck_employee_number_rule_prefix CHECK (
        prefix_rule ~ '^(?:[A-Za-z0-9_-]|[{](?:YYYY|YY|MM|DD)[}])*$'),
    CONSTRAINT ck_employee_number_rule_width CHECK (
        length(regexp_replace(regexp_replace(prefix_rule, '[{]YYYY[}]', '0000', 'g'),
            '[{](?:YY|MM|DD)[}]', '00', 'g')) + sequence_digits <= 16)
);

INSERT INTO jianshen_iam.employee_number_rule(tenant_id, sequence_digits, next_sequence)
SELECT tenant_id, greatest(6, length(count(*)::text)), count(*) + 1
FROM public.rbac3_user GROUP BY tenant_id;

WITH ranked AS (
    SELECT id, tenant_id, created_at,
           row_number() OVER (PARTITION BY tenant_id ORDER BY created_at, id) AS sequence
    FROM public.rbac3_user
)
UPDATE public.rbac3_user AS member
SET employee_no = 'YG' || to_char(ranked.created_at AT TIME ZONE 'UTC', 'YY')
    || lpad(ranked.sequence::text, rule.sequence_digits, '0')
FROM ranked JOIN jianshen_iam.employee_number_rule AS rule USING (tenant_id)
WHERE member.tenant_id = ranked.tenant_id AND member.id = ranked.id;

ALTER TABLE public.rbac3_user
    ALTER COLUMN employee_no SET NOT NULL,
    ADD CONSTRAINT ck_rbac3_user_employee_no CHECK (employee_no ~ '^[A-Za-z0-9_-]{1,16}$'),
    ADD CONSTRAINT uk_rbac3_user_employee_no UNIQUE (tenant_id, employee_no);

CREATE FUNCTION jianshen_iam.render_employee_number(p_prefix varchar, p_digits integer, p_sequence bigint, p_date date)
RETURNS varchar
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
DECLARE
    expanded text;
BEGIN
    IF length(p_prefix) > 48 OR p_prefix !~ '^(?:[A-Za-z0-9_-]|[{](?:YYYY|YY|MM|DD)[}])*$'
        OR p_digits NOT BETWEEN 1 AND 16 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'EMPLOYEE_NUMBER_RULE_INVALID';
    END IF;
    expanded := replace(replace(replace(replace(p_prefix,
        '{YYYY}', to_char(p_date, 'YYYY')), '{YY}', to_char(p_date, 'YY')),
        '{MM}', to_char(p_date, 'MM')), '{DD}', to_char(p_date, 'DD'));
    IF length(expanded) + p_digits > 16 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'EMPLOYEE_NUMBER_RULE_INVALID';
    END IF;
    IF p_sequence < 1 OR length(p_sequence::text) > p_digits THEN
        RAISE EXCEPTION USING ERRCODE = '22003', MESSAGE = 'EMPLOYEE_NUMBER_SEQUENCE_EXHAUSTED';
    END IF;
    RETURN expanded || lpad(p_sequence::text, p_digits, '0');
END;
$$;

CREATE FUNCTION jianshen_iam.next_available_employee_number(
    p_tenant bigint, p_prefix varchar, p_digits integer, p_start bigint, p_date date)
RETURNS TABLE (sequence_value bigint, employee_no varchar)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
DECLARE
    next_value bigint := p_start;
    candidate varchar;
BEGIN
    LOOP
        candidate := jianshen_iam.render_employee_number(p_prefix, p_digits, next_value, p_date);
        IF NOT EXISTS (
            SELECT FROM public.rbac3_user AS member
            WHERE member.tenant_id = p_tenant AND member.employee_no = candidate
        ) THEN
            RETURN QUERY SELECT next_value, candidate;
            RETURN;
        END IF;
        next_value := next_value + 1;
    END LOOP;
END;
$$;

CREATE FUNCTION jianshen_iam.preview_employee_number(
    p_tenant bigint, p_prefix varchar, p_digits integer, p_date date)
RETURNS TABLE (prefix_rule varchar, sequence_digits integer, rule_version bigint, preview_employee_no varchar)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
DECLARE
    next_sequence_value bigint;
BEGIN
    SELECT coalesce(p_prefix, rule.prefix_rule, 'YG{YY}'), coalesce(p_digits, rule.sequence_digits, 6),
           coalesce(rule.version, 0), coalesce(rule.next_sequence, 1)
    INTO prefix_rule, sequence_digits, rule_version, next_sequence_value
    FROM (SELECT p_tenant AS tenant_id) AS request
    LEFT JOIN jianshen_iam.employee_number_rule AS rule USING (tenant_id);
    BEGIN
        SELECT candidate.employee_no INTO STRICT preview_employee_no
        FROM jianshen_iam.next_available_employee_number(
            p_tenant, prefix_rule, sequence_digits, next_sequence_value, p_date) AS candidate;
    EXCEPTION WHEN numeric_value_out_of_range THEN
        IF p_prefix IS NOT NULL OR p_digits IS NOT NULL THEN RAISE; END IF;
        preview_employee_no := null;
    END;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION jianshen_iam.change_employee_number_rule(
    p_tenant bigint, p_prefix varchar, p_digits integer, p_expected_version bigint, p_date date)
RETURNS TABLE (prefix_rule varchar, sequence_digits integer, rule_version bigint, preview_employee_no varchar)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO jianshen_iam.employee_number_rule(tenant_id) VALUES (p_tenant)
        ON CONFLICT (tenant_id) DO NOTHING;
    UPDATE jianshen_iam.employee_number_rule AS rule
        SET prefix_rule = p_prefix, sequence_digits = p_digits, version = rule.version + 1
        WHERE rule.tenant_id = p_tenant AND rule.version = p_expected_version;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY SELECT * FROM jianshen_iam.preview_employee_number(p_tenant, p_prefix, p_digits, p_date);
END;
$$;

CREATE FUNCTION jianshen_iam.assign_employee_number()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    current_rule jianshen_iam.employee_number_rule%ROWTYPE;
    next_value bigint;
    candidate varchar;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.employee_no IS DISTINCT FROM OLD.employee_no THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'EMPLOYEE_NUMBER_IMMUTABLE';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.employee_no IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'EMPLOYEE_NUMBER_SERVER_ASSIGNED';
    END IF;
    INSERT INTO jianshen_iam.employee_number_rule(tenant_id) VALUES (NEW.tenant_id)
        ON CONFLICT (tenant_id) DO NOTHING;
    SELECT * INTO STRICT current_rule
        FROM jianshen_iam.employee_number_rule AS rule WHERE rule.tenant_id = NEW.tenant_id FOR UPDATE;
    SELECT available.sequence_value, available.employee_no INTO STRICT next_value, candidate
        FROM jianshen_iam.next_available_employee_number(NEW.tenant_id, current_rule.prefix_rule,
            current_rule.sequence_digits, current_rule.next_sequence, (transaction_timestamp() AT TIME ZONE 'UTC')::date) AS available;
    UPDATE jianshen_iam.employee_number_rule
        SET next_sequence = next_value + 1 WHERE tenant_id = NEW.tenant_id;
    NEW.employee_no := candidate;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_rbac3_employee_number
BEFORE INSERT OR UPDATE OF employee_no ON public.rbac3_user
FOR EACH ROW EXECUTE FUNCTION jianshen_iam.assign_employee_number();
