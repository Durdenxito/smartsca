CREATE FUNCTION sca_evidence_document(aid uuid, eid uuid, payload jsonb) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_object('source',e.source,'collectedAt',e.collected_at,'sourceDate',e.source_date,
        'status',e.status,'diagnostic',e.diagnostic,'value',CASE WHEN e.has_value THEN payload ELSE 'null'::jsonb END)
    FROM analysis_evidence e WHERE e.analysis_id=aid AND e.evidence_id=eid
$$;

CREATE FUNCTION sca_cvss_document(aid uuid, eid uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT sca_evidence_document(aid,eid,COALESCE((SELECT jsonb_agg(jsonb_build_object(
        'version',v.version,'vector',v.vector,'source',v.source) ORDER BY v.ordinal)
        FROM analysis_cvss_vectors v WHERE v.analysis_id=aid AND v.evidence_id=eid),'[]'::jsonb))
$$;

CREATE FUNCTION sca_graph_document(aid uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN s.graph_present THEN jsonb_build_object(
        'rootsByModule',COALESCE((SELECT jsonb_object_agg(r.module,c.graph_key)
            FROM analysis_module_roots r JOIN analysis_components c USING(analysis_id,component_id)
            WHERE r.analysis_id=aid),'{}'::jsonb),
        'components',COALESCE((SELECT jsonb_object_agg(c.graph_key,jsonb_build_object('purl',c.purl,
            'ecosystem',c.ecosystem,'name',c.name,'version',c.version,'metadata',c.metadata))
            FROM analysis_components c WHERE c.analysis_id=aid),'{}'::jsonb),
        'edges',COALESCE((SELECT jsonb_agg(jsonb_build_object('parentPurl',p.graph_key,'childPurl',c.graph_key,
            'context',jsonb_build_object('module',e.module,'originalScope',e.original_scope,'normalizedContext',e.normalized_context)) ORDER BY e.ordinal)
            FROM analysis_dependency_edges e JOIN analysis_components p ON p.analysis_id=e.analysis_id AND p.component_id=e.parent_id
            JOIN analysis_components c ON c.analysis_id=e.analysis_id AND c.component_id=e.child_id
            WHERE e.analysis_id=aid),'[]'::jsonb)) ELSE 'null'::jsonb END
    FROM analysis_record_state s WHERE s.analysis_id=aid
$$;

CREATE FUNCTION sca_advisory_document(aid uuid, advisory uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT sca_evidence_document(aid,a.evidence_id,jsonb_build_object('id',a.external_id,
        'summary',a.summary,'description',a.description,'rawResponse',a.raw_response,
        'aliases',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_advisory_aliases x
            WHERE x.analysis_id=aid AND x.advisory_id=advisory),'[]'::jsonb),
        'references',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_advisory_references x
            WHERE x.analysis_id=aid AND x.advisory_id=advisory),'[]'::jsonb),
        'cvss',sca_cvss_document(aid,a.cvss_id),
        'affected',COALESCE((SELECT jsonb_agg(jsonb_build_object('ecosystem',p.ecosystem,'name',p.name,'ranges',p.ranges,
            'versions',COALESCE((SELECT jsonb_agg(v.version ORDER BY v.ordinal) FROM analysis_package_versions v
                WHERE v.analysis_id=aid AND v.package_id=p.package_id AND v.kind='AFFECTED'),'[]'::jsonb),
            'fixedVersions',COALESCE((SELECT jsonb_agg(v.version ORDER BY v.ordinal) FROM analysis_package_versions v
                WHERE v.analysis_id=aid AND v.package_id=p.package_id AND v.kind='FIXED'),'[]'::jsonb),
            'cvss',sca_cvss_document(aid,p.cvss_id)) ORDER BY p.ordinal)
            FROM analysis_affected_packages p WHERE p.analysis_id=aid AND p.advisory_id=advisory),'[]'::jsonb)))
    FROM analysis_advisories a WHERE a.analysis_id=aid AND a.advisory_id=advisory
$$;

CREATE FUNCTION sca_signal_document(aid uuid, vid uuid, signal_kind text) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT sca_evidence_document(aid,g.evidence_id,CASE WHEN signal_kind='EPSS' THEN
        COALESCE((SELECT jsonb_object_agg(o.cve,sca_evidence_document(aid,o.evidence_id,
            CASE WHEN o.has_value THEN jsonb_build_object('probability',o.probability,'percentile',o.percentile) ELSE 'null'::jsonb END))
            FROM analysis_epss_observations o WHERE o.analysis_id=aid AND o.vulnerability_id=vid),'{}'::jsonb)
        ELSE COALESCE((SELECT jsonb_object_agg(o.cve,sca_evidence_document(aid,o.evidence_id,to_jsonb(o.listed)))
            FROM analysis_kev_observations o WHERE o.analysis_id=aid AND o.vulnerability_id=vid),'{}'::jsonb) END)
    FROM analysis_signal_groups g WHERE g.analysis_id=aid AND g.vulnerability_id=vid AND g.kind=signal_kind
$$;

CREATE FUNCTION sca_vulnerabilities_document(aid uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN s.vulnerabilities_present THEN jsonb_build_object(
        'findings',COALESCE((SELECT jsonb_agg(jsonb_build_object('componentPurl',c.purl,'vulnerabilityId',v.external_id) ORDER BY o.ordinal)
            FROM analysis_finding_occurrences o JOIN analysis_findings f ON f.analysis_id=o.analysis_id AND f.ordinal=o.finding_ordinal
            JOIN analysis_components c ON c.analysis_id=f.analysis_id AND c.component_id=f.component_id
            JOIN analysis_vulnerabilities v ON v.analysis_id=f.analysis_id AND v.vulnerability_id=f.vulnerability_id WHERE f.analysis_id=aid),'[]'::jsonb),
        'vulnerabilities',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',v.external_id,
            'aliases',COALESCE((SELECT jsonb_agg(x.alias ORDER BY x.ordinal) FROM analysis_vulnerability_aliases x
                WHERE x.analysis_id=aid AND x.vulnerability_id=v.vulnerability_id),'[]'::jsonb),
            'advisories',COALESCE((SELECT jsonb_object_agg(a.map_key,sca_advisory_document(aid,a.advisory_id)) FROM analysis_advisories a
                WHERE a.analysis_id=aid AND a.vulnerability_id=v.vulnerability_id),'{}'::jsonb),
            'epssByCve',sca_signal_document(aid,v.vulnerability_id,'EPSS'),
            'kevByCve',sca_signal_document(aid,v.vulnerability_id,'KEV')) ORDER BY v.ordinal)
            FROM analysis_vulnerabilities v WHERE v.analysis_id=aid),'[]'::jsonb),
        'componentQueries',COALESCE((SELECT jsonb_object_agg(c.purl,sca_evidence_document(aid,q.evidence_id,
            COALESCE((SELECT jsonb_agg(m.identifier ORDER BY m.ordinal) FROM analysis_query_matches m
                WHERE m.analysis_id=aid AND m.component_id=q.component_id),'[]'::jsonb)))
            FROM analysis_component_queries q JOIN analysis_components c USING(analysis_id,component_id)
            WHERE q.analysis_id=aid),'{}'::jsonb)) ELSE 'null'::jsonb END
    FROM analysis_record_state s WHERE s.analysis_id=aid
$$;

CREATE FUNCTION sca_relational_payload(aid uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_object('project',jsonb_build_object('id',p.project_id,'name',p.name,'ecosystem',p.ecosystem,
        'sourceReference',p.source_reference,'analyzedReference',p.analyzed_reference,
        'modules',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_project_modules x WHERE x.analysis_id=aid),'[]'::jsonb),
        'profiles',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_project_profiles x WHERE x.analysis_id=aid),'[]'::jsonb)),
        'configuration',jsonb_build_object('environmentId',c.environment_id,'declaredDeployment',c.declared_deployment,
        'modules',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_selected_modules x WHERE x.analysis_id=aid),'[]'::jsonb),
        'profiles',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_selected_profiles x WHERE x.analysis_id=aid),'[]'::jsonb),
        'scopes',COALESCE((SELECT jsonb_agg(x.value ORDER BY x.ordinal) FROM analysis_selected_scopes x WHERE x.analysis_id=aid),'[]'::jsonb)),
        'dependencyGraph',sca_graph_document(aid),'vulnerabilitySnapshot',sca_vulnerabilities_document(aid),
        'healthAssessments',d.health_assessments,'riskSnapshot',d.risk_snapshot,'interpretationSnapshot',d.interpretation_snapshot)
    FROM analysis_project_snapshots p JOIN analysis_configurations c USING(analysis_id)
    JOIN analysis_saved_documents d USING(analysis_id) WHERE p.analysis_id=aid
$$;

CREATE FUNCTION sca_legacy_payload(aid uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_object('project',jsonb_build_object('id',project_id,'name',project_name,'ecosystem',project_ecosystem,
        'sourceReference',source_reference,'analyzedReference',analyzed_reference,'modules',project_modules,'profiles',project_profiles),
        'configuration',jsonb_build_object('modules',modules,'profiles',profiles,'scopes',scopes,'environmentId',environment_id,'declaredDeployment',declared_deployment),
        'dependencyGraph',dependency_graph,'vulnerabilitySnapshot',vulnerability_snapshot,'healthAssessments',health_assessments,
        'riskSnapshot',risk_snapshot,'interpretationSnapshot',interpretation_snapshot)
    FROM analyses WHERE id=aid
$$;

CREATE FUNCTION sca_analysis_document(aid uuid) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT sca_relational_payload(aid) || jsonb_build_object('id',a.id,'status',a.status,'currentStep',a.current_step,
        'createdAt',a.created_at,'startedAt',a.started_at,'finishedAt',a.finished_at,'engineVersion',a.engine_version,
        'diagnostics',a.diagnostics,'environmentVersions',a.environment_versions)
    FROM analyses a JOIN analysis_record_state s ON s.analysis_id=a.id
    WHERE a.id=aid AND s.verified AND s.record_version=1
$$;

CREATE FUNCTION sca_store_evidence(aid uuid, doc jsonb) RETURNS uuid
LANGUAGE plpgsql AS $$
DECLARE eid uuid;
BEGIN
    IF doc IS NULL OR jsonb_typeof(doc)<>'object' OR
        ((doc->>'status'='DISPONIBLE') IS DISTINCT FROM (NULLIF(doc->'value','null'::jsonb) IS NOT NULL)) THEN
        RAISE EXCEPTION 'Invalid evidence envelope' USING ERRCODE='23514';
    END IF;
    INSERT INTO analysis_evidence(analysis_id,source,collected_at,source_date,status,diagnostic)
        VALUES(aid,doc->>'source',doc->'collectedAt',doc->>'sourceDate',doc->>'status',doc->>'diagnostic') RETURNING evidence_id INTO eid;
    RETURN eid;
END $$;

CREATE FUNCTION sca_store_cvss(aid uuid, doc jsonb) RETURNS uuid
LANGUAGE plpgsql AS $$
DECLARE eid uuid;
BEGIN
    eid:=sca_store_evidence(aid,doc);
    INSERT INTO analysis_cvss_groups VALUES(aid,eid,doc->>'status'='DISPONIBLE');
    IF doc->>'status'='DISPONIBLE' THEN
        INSERT INTO analysis_cvss_vectors(analysis_id,evidence_id,ordinal,version,vector,source)
        SELECT aid,eid,x.ordinality,x.value->>'version',x.value->>'vector',x.value->>'source'
        FROM jsonb_array_elements(doc->'value') WITH ORDINALITY x;
    END IF;
    RETURN eid;
END $$;
