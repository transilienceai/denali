-- Admit metadata-only Agent Beacon archives through the existing durable
-- runtime-evidence gateway.  Beacon remains the collector; agent_beacon uses
-- the same presigned archive transport and immutable receipt chain as the
-- existing OpenShell and runtime-sensor contracts.

ALTER TABLE runtime_sensor_enrollment
    DROP CONSTRAINT runtime_sensor_enrollment_source_contract_v2_check;
ALTER TABLE runtime_sensor
    DROP CONSTRAINT runtime_sensor_source_contract_v2_check;
ALTER TABLE runtime_evidence_upload_intent
    DROP CONSTRAINT runtime_evidence_upload_source_contract_v2_check,
    DROP CONSTRAINT runtime_evidence_upload_schema_v2_check,
    DROP CONSTRAINT runtime_evidence_upload_transport_kind_check;
ALTER TABLE runtime_evidence_receipt
    DROP CONSTRAINT runtime_evidence_receipt_source_contract_v2_check,
    DROP CONSTRAINT runtime_evidence_receipt_schema_v2_check;

ALTER TABLE runtime_sensor_enrollment
    ADD CONSTRAINT runtime_sensor_enrollment_source_contract_v3_check CHECK (
        source_contract IN (
            'agent_beacon', 'openshell', 'runtime_sensor', 'otlp_genai'
        )
    ) NOT VALID;

ALTER TABLE runtime_sensor
    ADD CONSTRAINT runtime_sensor_source_contract_v3_check CHECK (
        source_contract IN (
            'agent_beacon', 'openshell', 'runtime_sensor', 'otlp_genai'
        )
    ) NOT VALID;

ALTER TABLE runtime_evidence_upload_intent
    ADD CONSTRAINT runtime_evidence_upload_source_contract_v3_check CHECK (
        source_contract IN (
            'agent_beacon', 'openshell', 'runtime_sensor', 'otlp_genai'
        )
    ) NOT VALID,
    ADD CONSTRAINT runtime_evidence_upload_schema_v3_check CHECK (
        requested_schema_version = '1'
        AND resolved_schema_version = '1'
        AND source_contract IN (
            'agent_beacon', 'openshell', 'runtime_sensor', 'otlp_genai'
        )
    ) NOT VALID,
    ADD CONSTRAINT runtime_evidence_upload_transport_kind_v2_check CHECK (
        (source_contract IN ('agent_beacon', 'openshell', 'runtime_sensor')
          AND transport_kind = 'client_presigned')
        OR
        (source_contract = 'otlp_genai'
          AND transport_kind = 'server_projection')
    ) NOT VALID;

ALTER TABLE runtime_evidence_receipt
    ADD CONSTRAINT runtime_evidence_receipt_source_contract_v3_check CHECK (
        source_contract IN (
            'agent_beacon', 'openshell', 'runtime_sensor', 'otlp_genai'
        )
    ) NOT VALID,
    ADD CONSTRAINT runtime_evidence_receipt_schema_v3_check CHECK (
        requested_schema_version = '1'
        AND resolved_schema_version = '1'
        AND source_contract IN (
            'agent_beacon', 'openshell', 'runtime_sensor', 'otlp_genai'
        )
    ) NOT VALID;

ALTER TABLE runtime_sensor_enrollment
    VALIDATE CONSTRAINT runtime_sensor_enrollment_source_contract_v3_check;
ALTER TABLE runtime_sensor
    VALIDATE CONSTRAINT runtime_sensor_source_contract_v3_check;
ALTER TABLE runtime_evidence_upload_intent
    VALIDATE CONSTRAINT runtime_evidence_upload_source_contract_v3_check;
ALTER TABLE runtime_evidence_upload_intent
    VALIDATE CONSTRAINT runtime_evidence_upload_schema_v3_check;
ALTER TABLE runtime_evidence_upload_intent
    VALIDATE CONSTRAINT runtime_evidence_upload_transport_kind_v2_check;
ALTER TABLE runtime_evidence_receipt
    VALIDATE CONSTRAINT runtime_evidence_receipt_source_contract_v3_check;
ALTER TABLE runtime_evidence_receipt
    VALIDATE CONSTRAINT runtime_evidence_receipt_schema_v3_check;

DROP INDEX runtime_evidence_upload_legacy_active_digest_idx;
CREATE UNIQUE INDEX runtime_evidence_upload_legacy_active_digest_idx
    ON runtime_evidence_upload_intent
       (tenant_id, sensor_id, sensor_epoch, batch_digest)
    WHERE state = 'staging'
      AND source_contract IN ('agent_beacon', 'openshell', 'runtime_sensor');

DROP INDEX runtime_evidence_receipt_legacy_digest_idx;
CREATE UNIQUE INDEX runtime_evidence_receipt_legacy_digest_idx
    ON runtime_evidence_receipt
       (tenant_id, sensor_id, sensor_epoch, batch_digest)
    WHERE receipt_kind = 'evidence'
      AND source_contract IN ('agent_beacon', 'openshell', 'runtime_sensor');
