-- Original snapshots remain available for compatibility and reconciliation.
CREATE FUNCTION sca_identity_key(value text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$ SELECT sha256(convert_to(value, 'UTF8')) $$;

CREATE TABLE analysis_record_state (
    analysis_id uuid PRIMARY KEY REFERENCES analyses(id),
    record_version integer NOT NULL DEFAULT 0 CHECK (record_version IN (0, 1)),
    verified boolean NOT NULL DEFAULT false,
    graph_present boolean NOT NULL DEFAULT false,
    vulnerabilities_present boolean NOT NULL DEFAULT false,
    checked_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    failure_code varchar(5),
    CHECK (NOT verified OR (record_version = 1 AND failure_code IS NULL))
);
CREATE INDEX analysis_records_pending ON analysis_record_state(checked_at, analysis_id) WHERE NOT verified;

CREATE TABLE analysis_project_snapshots (
    analysis_id uuid PRIMARY KEY REFERENCES analysis_record_state(analysis_id) ON DELETE CASCADE,
    project_id text NOT NULL, name text NOT NULL, ecosystem text NOT NULL CHECK (ecosystem IN ('maven','pypi')),
    source_reference text NOT NULL, analyzed_reference text NOT NULL
);
CREATE TABLE analysis_configurations (
    analysis_id uuid PRIMARY KEY REFERENCES analysis_record_state(analysis_id) ON DELETE CASCADE,
    environment_id text NOT NULL, declared_deployment text
);
CREATE TABLE analysis_selected_modules (
    analysis_id uuid NOT NULL REFERENCES analysis_configurations(analysis_id) ON DELETE CASCADE,
    ordinal integer NOT NULL CHECK (ordinal > 0), value text NOT NULL,
    value_key bytea GENERATED ALWAYS AS (sca_identity_key(value)) STORED,
    PRIMARY KEY(analysis_id, ordinal), UNIQUE(analysis_id, value_key)
);
CREATE TABLE analysis_selected_profiles (LIKE analysis_selected_modules INCLUDING ALL);
ALTER TABLE analysis_selected_profiles ADD FOREIGN KEY(analysis_id) REFERENCES analysis_configurations(analysis_id) ON DELETE CASCADE;
CREATE TABLE analysis_selected_scopes (LIKE analysis_selected_modules INCLUDING ALL);
ALTER TABLE analysis_selected_scopes ADD FOREIGN KEY(analysis_id) REFERENCES analysis_configurations(analysis_id) ON DELETE CASCADE;
CREATE TABLE analysis_project_modules (LIKE analysis_selected_modules INCLUDING ALL);
ALTER TABLE analysis_project_modules ADD FOREIGN KEY(analysis_id) REFERENCES analysis_project_snapshots(analysis_id) ON DELETE CASCADE;
CREATE TABLE analysis_project_profiles (LIKE analysis_selected_modules INCLUDING ALL);
ALTER TABLE analysis_project_profiles ADD FOREIGN KEY(analysis_id) REFERENCES analysis_project_snapshots(analysis_id) ON DELETE CASCADE;

CREATE TABLE analysis_saved_documents (
    analysis_id uuid PRIMARY KEY REFERENCES analysis_record_state(analysis_id) ON DELETE CASCADE,
    health_assessments jsonb, risk_snapshot jsonb, interpretation_snapshot jsonb
);
CREATE TABLE analysis_components (
    analysis_id uuid NOT NULL REFERENCES analysis_record_state(analysis_id) ON DELETE CASCADE,
    component_id uuid NOT NULL DEFAULT gen_random_uuid(), ordinal integer NOT NULL CHECK(ordinal > 0),
    graph_key text NOT NULL, graph_key_hash bytea GENERATED ALWAYS AS(sca_identity_key(graph_key)) STORED,
    purl text NOT NULL, purl_key bytea GENERATED ALWAYS AS(sca_identity_key(purl)) STORED,
    ecosystem text NOT NULL, name text NOT NULL, version text NOT NULL, metadata jsonb NOT NULL,
    PRIMARY KEY(analysis_id, component_id), UNIQUE(analysis_id, graph_key_hash), UNIQUE(analysis_id, ordinal),
    UNIQUE(analysis_id,purl_key), CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE TABLE analysis_module_roots (
    analysis_id uuid NOT NULL, module text NOT NULL,
    module_key bytea GENERATED ALWAYS AS(sca_identity_key(module)) STORED,
    component_id uuid NOT NULL,
    PRIMARY KEY(analysis_id, module_key),
    FOREIGN KEY(analysis_id, component_id) REFERENCES analysis_components(analysis_id, component_id) ON DELETE CASCADE
);
CREATE TABLE analysis_dependency_edges (
    analysis_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0),
    parent_id uuid NOT NULL, child_id uuid NOT NULL, module text NOT NULL,
    module_key bytea GENERATED ALWAYS AS(sca_identity_key(module)) STORED,
    original_scope text NOT NULL, normalized_context text NOT NULL,
    edge_key bytea GENERATED ALWAYS AS(sca_identity_key(parent_id::text || '/' || child_id::text || '/' ||
        length(module)::text || ':' || module || length(original_scope)::text || ':' || original_scope || normalized_context)) STORED,
    PRIMARY KEY(analysis_id, ordinal), UNIQUE(analysis_id, edge_key),
    FOREIGN KEY(analysis_id, parent_id) REFERENCES analysis_components(analysis_id, component_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, child_id) REFERENCES analysis_components(analysis_id, component_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, module_key) REFERENCES analysis_module_roots(analysis_id, module_key) ON DELETE CASCADE
);
CREATE INDEX analysis_edges_parent ON analysis_dependency_edges(analysis_id, module_key, parent_id, ordinal);
CREATE INDEX analysis_edges_child ON analysis_dependency_edges(analysis_id, child_id);

CREATE TABLE analysis_evidence (
    analysis_id uuid NOT NULL REFERENCES analysis_record_state(analysis_id) ON DELETE CASCADE,
    evidence_id uuid NOT NULL DEFAULT gen_random_uuid(),
    source text NOT NULL, collected_at jsonb NOT NULL CHECK(jsonb_typeof(collected_at) IN ('number','string')), source_date text, diagnostic text,
    status text NOT NULL CHECK(status IN ('DISPONIBLE','ERROR','NO_DISPONIBLE','NO_APLICABLE')),
    has_value boolean GENERATED ALWAYS AS(status = 'DISPONIBLE') STORED,
    PRIMARY KEY(analysis_id, evidence_id), UNIQUE(analysis_id, evidence_id, has_value)
);
COMMENT ON COLUMN analysis_evidence.collected_at IS 'Original Instant representation, numeric seconds or ISO text, preserves nanoseconds without replacing collection time.';

CREATE TABLE analysis_vulnerabilities (
    analysis_id uuid NOT NULL REFERENCES analysis_record_state(analysis_id) ON DELETE CASCADE,
    vulnerability_id uuid NOT NULL DEFAULT gen_random_uuid(), ordinal integer NOT NULL CHECK(ordinal > 0),
    external_id text NOT NULL, identity_key bytea GENERATED ALWAYS AS(sca_identity_key(external_id)) STORED,
    PRIMARY KEY(analysis_id, vulnerability_id), UNIQUE(analysis_id, ordinal)
);
-- Historical snapshots may repeat an identifier with identical or different observations.
CREATE INDEX analysis_vulnerability_identity ON analysis_vulnerabilities(analysis_id, identity_key, ordinal);
CREATE TABLE analysis_vulnerability_aliases (
    analysis_id uuid NOT NULL, vulnerability_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0),
    alias text NOT NULL, alias_key bytea GENERATED ALWAYS AS(sca_identity_key(alias)) STORED,
    PRIMARY KEY(analysis_id, vulnerability_id, ordinal), UNIQUE(analysis_id, vulnerability_id, alias_key),
    FOREIGN KEY(analysis_id, vulnerability_id) REFERENCES analysis_vulnerabilities(analysis_id, vulnerability_id) ON DELETE CASCADE
);
CREATE INDEX analysis_alias_lookup ON analysis_vulnerability_aliases(analysis_id, alias_key);
CREATE TABLE analysis_findings (
    analysis_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0), component_id uuid NOT NULL, vulnerability_id uuid NOT NULL,
    PRIMARY KEY(analysis_id, ordinal), UNIQUE(analysis_id, component_id, vulnerability_id),
    FOREIGN KEY(analysis_id, component_id) REFERENCES analysis_components(analysis_id, component_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, vulnerability_id) REFERENCES analysis_vulnerabilities(analysis_id, vulnerability_id) ON DELETE CASCADE
);
CREATE INDEX analysis_findings_vulnerability ON analysis_findings(analysis_id, vulnerability_id);
CREATE TABLE analysis_finding_occurrences (
    analysis_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0), finding_ordinal integer NOT NULL,
    PRIMARY KEY(analysis_id, ordinal),
    FOREIGN KEY(analysis_id, finding_ordinal) REFERENCES analysis_findings(analysis_id, ordinal) ON DELETE CASCADE
);
COMMENT ON TABLE analysis_finding_occurrences IS 'Original ordered positions preserve repeated historical findings; analysis_findings retains unique component/identifier pairs.';

CREATE TABLE analysis_cvss_groups (
    analysis_id uuid NOT NULL, evidence_id uuid NOT NULL, has_value boolean NOT NULL,
    PRIMARY KEY(analysis_id, evidence_id), UNIQUE(analysis_id, evidence_id, has_value),
    FOREIGN KEY(analysis_id, evidence_id, has_value) REFERENCES analysis_evidence(analysis_id, evidence_id, has_value) ON DELETE CASCADE
);
CREATE TABLE analysis_cvss_vectors (
    analysis_id uuid NOT NULL, evidence_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0),
    version text, vector text, source text, parent_available boolean NOT NULL DEFAULT true CHECK(parent_available),
    PRIMARY KEY(analysis_id, evidence_id, ordinal),
    FOREIGN KEY(analysis_id, evidence_id, parent_available) REFERENCES analysis_cvss_groups(analysis_id, evidence_id, has_value) ON DELETE CASCADE
);
CREATE TABLE analysis_advisories (
    analysis_id uuid NOT NULL, advisory_id uuid NOT NULL DEFAULT gen_random_uuid(), vulnerability_id uuid NOT NULL,
    map_key text NOT NULL, map_key_hash bytea GENERATED ALWAYS AS(sca_identity_key(map_key)) STORED,
    evidence_id uuid NOT NULL, has_value boolean NOT NULL,
    external_id text, summary text, description text, raw_response text, cvss_id uuid,
    PRIMARY KEY(analysis_id, advisory_id), UNIQUE(analysis_id, vulnerability_id, map_key_hash),
    FOREIGN KEY(analysis_id, vulnerability_id) REFERENCES analysis_vulnerabilities(analysis_id, vulnerability_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, evidence_id, has_value) REFERENCES analysis_evidence(analysis_id, evidence_id, has_value) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, cvss_id) REFERENCES analysis_cvss_groups(analysis_id, evidence_id) ON DELETE CASCADE
);
CREATE TABLE analysis_advisory_aliases (
    analysis_id uuid NOT NULL, advisory_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0), value text NOT NULL,
    PRIMARY KEY(analysis_id, advisory_id, ordinal),
    FOREIGN KEY(analysis_id, advisory_id) REFERENCES analysis_advisories(analysis_id, advisory_id) ON DELETE CASCADE
);
CREATE TABLE analysis_advisory_references (LIKE analysis_advisory_aliases INCLUDING ALL);
ALTER TABLE analysis_advisory_references ADD FOREIGN KEY(analysis_id, advisory_id) REFERENCES analysis_advisories(analysis_id, advisory_id) ON DELETE CASCADE;
CREATE TABLE analysis_affected_packages (
    analysis_id uuid NOT NULL, package_id uuid NOT NULL DEFAULT gen_random_uuid(), advisory_id uuid NOT NULL,
    ordinal integer NOT NULL CHECK(ordinal > 0), ecosystem text, name text, ranges text, cvss_id uuid NOT NULL,
    PRIMARY KEY(analysis_id, package_id), UNIQUE(analysis_id, advisory_id, ordinal),
    FOREIGN KEY(analysis_id, advisory_id) REFERENCES analysis_advisories(analysis_id, advisory_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, cvss_id) REFERENCES analysis_cvss_groups(analysis_id, evidence_id) ON DELETE CASCADE
);
CREATE TABLE analysis_package_versions (
    analysis_id uuid NOT NULL, package_id uuid NOT NULL, kind text NOT NULL CHECK(kind IN ('AFFECTED','FIXED')),
    ordinal integer NOT NULL CHECK(ordinal > 0), version text NOT NULL,
    PRIMARY KEY(analysis_id, package_id, kind, ordinal),
    FOREIGN KEY(analysis_id, package_id) REFERENCES analysis_affected_packages(analysis_id, package_id) ON DELETE CASCADE
);
CREATE TABLE analysis_component_queries (
    analysis_id uuid NOT NULL, component_id uuid NOT NULL, evidence_id uuid NOT NULL, has_value boolean NOT NULL,
    PRIMARY KEY(analysis_id, component_id), UNIQUE(analysis_id, component_id, has_value),
    FOREIGN KEY(analysis_id, component_id) REFERENCES analysis_components(analysis_id, component_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, evidence_id, has_value) REFERENCES analysis_evidence(analysis_id, evidence_id, has_value) ON DELETE CASCADE
);
CREATE TABLE analysis_query_matches (
    analysis_id uuid NOT NULL, component_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal > 0),
    identifier text NOT NULL, parent_available boolean NOT NULL DEFAULT true CHECK(parent_available),
    PRIMARY KEY(analysis_id, component_id, ordinal),
    FOREIGN KEY(analysis_id, component_id, parent_available) REFERENCES analysis_component_queries(analysis_id, component_id, has_value) ON DELETE CASCADE
);
CREATE TABLE analysis_signal_groups (
    analysis_id uuid NOT NULL, vulnerability_id uuid NOT NULL, kind text NOT NULL CHECK(kind IN ('EPSS','KEV')),
    evidence_id uuid NOT NULL, has_value boolean NOT NULL,
    PRIMARY KEY(analysis_id, vulnerability_id, kind), UNIQUE(analysis_id, vulnerability_id, kind, has_value),
    FOREIGN KEY(analysis_id, vulnerability_id) REFERENCES analysis_vulnerabilities(analysis_id, vulnerability_id) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, evidence_id, has_value) REFERENCES analysis_evidence(analysis_id, evidence_id, has_value) ON DELETE CASCADE
);
CREATE TABLE analysis_epss_observations (
    analysis_id uuid NOT NULL, vulnerability_id uuid NOT NULL, cve text NOT NULL,
    cve_key bytea GENERATED ALWAYS AS(sca_identity_key(cve)) STORED,
    kind text NOT NULL DEFAULT 'EPSS' CHECK(kind = 'EPSS'), parent_available boolean NOT NULL DEFAULT true CHECK(parent_available),
    evidence_id uuid NOT NULL, has_value boolean NOT NULL, probability double precision, percentile double precision,
    PRIMARY KEY(analysis_id, vulnerability_id, cve_key),
    FOREIGN KEY(analysis_id, vulnerability_id, kind, parent_available) REFERENCES analysis_signal_groups(analysis_id, vulnerability_id, kind, has_value) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, evidence_id, has_value) REFERENCES analysis_evidence(analysis_id, evidence_id, has_value) ON DELETE CASCADE,
    CHECK ((has_value AND probability >= 0 AND probability <= 1 AND percentile >= 0 AND percentile <= 1
        AND probability IS NOT NULL AND percentile IS NOT NULL) OR (NOT has_value AND probability IS NULL AND percentile IS NULL))
);
CREATE TABLE analysis_kev_observations (
    analysis_id uuid NOT NULL, vulnerability_id uuid NOT NULL, cve text NOT NULL,
    cve_key bytea GENERATED ALWAYS AS(sca_identity_key(cve)) STORED,
    kind text NOT NULL DEFAULT 'KEV' CHECK(kind = 'KEV'), parent_available boolean NOT NULL DEFAULT true CHECK(parent_available),
    evidence_id uuid NOT NULL, has_value boolean NOT NULL, listed boolean,
    PRIMARY KEY(analysis_id, vulnerability_id, cve_key),
    FOREIGN KEY(analysis_id, vulnerability_id, kind, parent_available) REFERENCES analysis_signal_groups(analysis_id, vulnerability_id, kind, has_value) ON DELETE CASCADE,
    FOREIGN KEY(analysis_id, evidence_id, has_value) REFERENCES analysis_evidence(analysis_id, evidence_id, has_value) ON DELETE CASCADE,
    CHECK(has_value = (listed IS NOT NULL))
);
-- Reverse FK lookups are used when atomically replacing an earlier verified projection.
CREATE INDEX analysis_advisory_evidence ON analysis_advisories(analysis_id,evidence_id);
CREATE INDEX analysis_advisory_cvss ON analysis_advisories(analysis_id,cvss_id);
CREATE INDEX analysis_package_cvss ON analysis_affected_packages(analysis_id,cvss_id);
CREATE INDEX analysis_query_evidence ON analysis_component_queries(analysis_id,evidence_id);
CREATE INDEX analysis_signal_evidence ON analysis_signal_groups(analysis_id,evidence_id);
CREATE INDEX analysis_epss_evidence ON analysis_epss_observations(analysis_id,evidence_id);
CREATE INDEX analysis_kev_evidence ON analysis_kev_observations(analysis_id,evidence_id);
