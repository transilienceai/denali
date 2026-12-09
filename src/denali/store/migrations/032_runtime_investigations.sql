CREATE UNIQUE INDEX IF NOT EXISTS runtime_detection_tenant_id_id_idx
    ON runtime_detection (tenant_id, id);

CREATE TABLE runtime_investigation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    primary_detection_id uuid NOT NULL,
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 180),
    summary text NOT NULL DEFAULT '' CHECK (char_length(summary) <= 4000),
    status text NOT NULL DEFAULT 'open' CHECK (
        status IN ('open', 'in_progress', 'monitoring', 'closed')
    ),
    priority text NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
    created_by text NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 256),
    owner_user_id text CHECK (
        owner_user_id IS NULL OR char_length(owner_user_id) BETWEEN 1 AND 256
    ),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz,
    CHECK (
        (status = 'closed' AND closed_at IS NOT NULL)
        OR (status <> 'closed' AND closed_at IS NULL)
    ),
    CONSTRAINT runtime_investigation_tenant_detection_fk
        FOREIGN KEY (tenant_id, primary_detection_id)
        REFERENCES runtime_detection (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX runtime_investigation_active_primary_idx
    ON runtime_investigation (tenant_id, primary_detection_id)
    WHERE status <> 'closed';

CREATE INDEX runtime_investigation_tenant_status_idx
    ON runtime_investigation (tenant_id, status, priority, updated_at DESC, id);

CREATE INDEX runtime_investigation_tenant_owner_idx
    ON runtime_investigation (tenant_id, owner_user_id, updated_at DESC)
    WHERE owner_user_id IS NOT NULL AND status <> 'closed';

CREATE TABLE runtime_investigation_detection (
    tenant_id uuid NOT NULL,
    investigation_id uuid NOT NULL,
    detection_id uuid NOT NULL,
    linked_by text NOT NULL CHECK (char_length(linked_by) BETWEEN 1 AND 256),
    linked_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runtime_investigation_detection_case_fk
        FOREIGN KEY (tenant_id, investigation_id)
        REFERENCES runtime_investigation (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT runtime_investigation_detection_detection_fk
        FOREIGN KEY (tenant_id, detection_id)
        REFERENCES runtime_detection (tenant_id, id) ON DELETE RESTRICT,
    PRIMARY KEY (tenant_id, investigation_id, detection_id)
);

CREATE INDEX runtime_investigation_detection_lookup_idx
    ON runtime_investigation_detection (tenant_id, detection_id, linked_at DESC);

CREATE TABLE runtime_investigation_event (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL,
    investigation_id uuid NOT NULL,
    event_type text NOT NULL CHECK (event_type IN (
        'created',
        'status_changed',
        'priority_changed',
        'owner_changed',
        'case_content_updated',
        'detection_linked'
    )),
    actor_user_id text NOT NULL CHECK (char_length(actor_user_id) BETWEEN 1 AND 256),
    details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runtime_investigation_event_case_fk
        FOREIGN KEY (tenant_id, investigation_id)
        REFERENCES runtime_investigation (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX runtime_investigation_event_case_idx
    ON runtime_investigation_event (tenant_id, investigation_id, created_at, id);

CREATE FUNCTION guard_runtime_investigation_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.id, NEW.tenant_id, NEW.primary_detection_id, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM
       ROW(OLD.id, OLD.tenant_id, OLD.primary_detection_id, OLD.created_by, OLD.created_at)
    THEN
        RAISE EXCEPTION 'runtime investigation identity is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_investigation_identity_immutable
    BEFORE UPDATE ON runtime_investigation
    FOR EACH ROW EXECUTE FUNCTION guard_runtime_investigation_identity();

CREATE FUNCTION deny_runtime_investigation_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime investigation events are append-only';
END;
$$;

CREATE TRIGGER runtime_investigation_event_append_only
    BEFORE UPDATE OR DELETE ON runtime_investigation_event
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_investigation_event_mutation();
