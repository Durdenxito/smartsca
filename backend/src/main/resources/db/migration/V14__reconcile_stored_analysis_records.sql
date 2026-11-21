CREATE FUNCTION sca_reconcile_analysis(aid uuid, replace_verified boolean DEFAULT false) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
    original analyses%ROWTYPE;
    entry record; vuln record; advisory record; affected record; signal record; observation record;
    vid uuid; adid uuid; pid uuid; cid uuid; eid uuid; cvssid uuid;
    value_doc jsonb; signal_kind text;
BEGIN
    SELECT * INTO STRICT original FROM analyses WHERE id=aid FOR UPDATE;
    -- An active worker owns its unfinished snapshot. It will write records atomically at finish.
    IF original.status='EN_EJECUCION' THEN RETURN false; END IF;
    IF NOT replace_verified AND EXISTS(SELECT 1 FROM analysis_record_state WHERE analysis_id=aid AND verified) THEN RETURN false; END IF;
    DELETE FROM analysis_record_state WHERE analysis_id=aid;
    INSERT INTO analysis_record_state(analysis_id,graph_present,vulnerabilities_present)
        VALUES(aid,NULLIF(original.dependency_graph,'null'::jsonb) IS NOT NULL,NULLIF(original.vulnerability_snapshot,'null'::jsonb) IS NOT NULL);
    INSERT INTO analysis_project_snapshots VALUES(aid,original.project_id,original.project_name,original.project_ecosystem,
        original.source_reference,original.analyzed_reference);
    INSERT INTO analysis_configurations VALUES(aid,original.environment_id,original.declared_deployment);
    INSERT INTO analysis_selected_modules(analysis_id,ordinal,value) SELECT aid,n,v FROM unnest(original.modules) WITH ORDINALITY x(v,n);
    INSERT INTO analysis_selected_profiles(analysis_id,ordinal,value) SELECT aid,n,v FROM unnest(original.profiles) WITH ORDINALITY x(v,n);
    INSERT INTO analysis_selected_scopes(analysis_id,ordinal,value) SELECT aid,n,v FROM unnest(original.scopes) WITH ORDINALITY x(v,n);
    INSERT INTO analysis_project_modules(analysis_id,ordinal,value) SELECT aid,n,v FROM unnest(original.project_modules) WITH ORDINALITY x(v,n);
    INSERT INTO analysis_project_profiles(analysis_id,ordinal,value) SELECT aid,n,v FROM unnest(original.project_profiles) WITH ORDINALITY x(v,n);
    INSERT INTO analysis_saved_documents VALUES(aid,original.health_assessments,original.risk_snapshot,original.interpretation_snapshot);

    IF NULLIF(original.dependency_graph,'null'::jsonb) IS NOT NULL THEN
        INSERT INTO analysis_components(analysis_id,ordinal,graph_key,purl,ecosystem,name,version,metadata)
            SELECT aid,row_number() OVER(ORDER BY x.key),x.key,x.value->>'purl',x.value->>'ecosystem',
                x.value->>'name',x.value->>'version',x.value->'metadata' FROM jsonb_each(original.dependency_graph->'components') x;
        INSERT INTO analysis_module_roots(analysis_id,module,component_id)
            SELECT aid,x.key,(SELECT c.component_id FROM analysis_components c WHERE c.analysis_id=aid AND c.graph_key_hash=sca_identity_key(x.value) AND c.graph_key=x.value)
            FROM jsonb_each_text(original.dependency_graph->'rootsByModule') x;
        INSERT INTO analysis_dependency_edges(analysis_id,ordinal,parent_id,child_id,module,original_scope,normalized_context)
            SELECT aid,x.ordinality,
                (SELECT c.component_id FROM analysis_components c WHERE c.analysis_id=aid AND c.graph_key_hash=sca_identity_key(x.value->>'parentPurl') AND c.graph_key=x.value->>'parentPurl'),
                (SELECT c.component_id FROM analysis_components c WHERE c.analysis_id=aid AND c.graph_key_hash=sca_identity_key(x.value->>'childPurl') AND c.graph_key=x.value->>'childPurl'),
                x.value->'context'->>'module',x.value->'context'->>'originalScope',x.value->'context'->>'normalizedContext'
            FROM jsonb_array_elements(original.dependency_graph->'edges') WITH ORDINALITY x;
    END IF;

    IF NULLIF(original.vulnerability_snapshot,'null'::jsonb) IS NOT NULL THEN
        FOR vuln IN SELECT x.value,x.ordinality FROM jsonb_array_elements(original.vulnerability_snapshot->'vulnerabilities') WITH ORDINALITY x LOOP
            INSERT INTO analysis_vulnerabilities(analysis_id,ordinal,external_id) VALUES(aid,vuln.ordinality,vuln.value->>'id') RETURNING vulnerability_id INTO vid;
            INSERT INTO analysis_vulnerability_aliases(analysis_id,vulnerability_id,ordinal,alias)
                SELECT aid,vid,x.ordinality,x.value FROM jsonb_array_elements_text(vuln.value->'aliases') WITH ORDINALITY x;
            FOR advisory IN SELECT x.key,x.value FROM jsonb_each(vuln.value->'advisories') x LOOP
                eid:=sca_store_evidence(aid,advisory.value);
                value_doc:=NULLIF(advisory.value->'value','null'::jsonb);
                cvssid:=CASE WHEN value_doc IS NOT NULL THEN sca_store_cvss(aid,value_doc->'cvss') ELSE NULL END;
                INSERT INTO analysis_advisories(analysis_id,vulnerability_id,map_key,evidence_id,has_value,
                    external_id,summary,description,raw_response,cvss_id)
                    VALUES(aid,vid,advisory.key,eid,value_doc IS NOT NULL,value_doc->>'id',value_doc->>'summary',
                        value_doc->>'description',value_doc->>'rawResponse',cvssid) RETURNING advisory_id INTO adid;
                IF value_doc IS NOT NULL THEN
                    INSERT INTO analysis_advisory_aliases(analysis_id,advisory_id,ordinal,value)
                        SELECT aid,adid,x.ordinality,x.value FROM jsonb_array_elements_text(value_doc->'aliases') WITH ORDINALITY x;
                    INSERT INTO analysis_advisory_references(analysis_id,advisory_id,ordinal,value)
                        SELECT aid,adid,x.ordinality,x.value FROM jsonb_array_elements_text(value_doc->'references') WITH ORDINALITY x;
                    FOR affected IN SELECT x.value,x.ordinality FROM jsonb_array_elements(value_doc->'affected') WITH ORDINALITY x LOOP
                        cvssid:=sca_store_cvss(aid,affected.value->'cvss');
                        INSERT INTO analysis_affected_packages(analysis_id,advisory_id,ordinal,ecosystem,name,ranges,cvss_id)
                            VALUES(aid,adid,affected.ordinality,affected.value->>'ecosystem',affected.value->>'name',affected.value->>'ranges',cvssid) RETURNING package_id INTO pid;
                        INSERT INTO analysis_package_versions(analysis_id,package_id,kind,ordinal,version)
                            SELECT aid,pid,'AFFECTED',x.ordinality,x.value FROM jsonb_array_elements_text(affected.value->'versions') WITH ORDINALITY x;
                        INSERT INTO analysis_package_versions(analysis_id,package_id,kind,ordinal,version)
                            SELECT aid,pid,'FIXED',x.ordinality,x.value FROM jsonb_array_elements_text(affected.value->'fixedVersions') WITH ORDINALITY x;
                    END LOOP;
                END IF;
            END LOOP;
            FOR signal_kind IN SELECT unnest(ARRAY['EPSS','KEV']) LOOP
                value_doc:=vuln.value->CASE WHEN signal_kind='EPSS' THEN 'epssByCve' ELSE 'kevByCve' END;
                eid:=sca_store_evidence(aid,value_doc);
                INSERT INTO analysis_signal_groups VALUES(aid,vid,signal_kind,eid,value_doc->>'status'='DISPONIBLE');
                IF value_doc->>'status'='DISPONIBLE' THEN
                    FOR observation IN SELECT x.key,x.value FROM jsonb_each(value_doc->'value') x LOOP
                        eid:=sca_store_evidence(aid,observation.value);
                        IF signal_kind='EPSS' THEN
                            INSERT INTO analysis_epss_observations(analysis_id,vulnerability_id,cve,evidence_id,has_value,probability,percentile)
                                VALUES(aid,vid,observation.key,eid,observation.value->>'status'='DISPONIBLE',
                                    (observation.value->'value'->>'probability')::double precision,(observation.value->'value'->>'percentile')::double precision);
                        ELSE
                            INSERT INTO analysis_kev_observations(analysis_id,vulnerability_id,cve,evidence_id,has_value,listed)
                                VALUES(aid,vid,observation.key,eid,observation.value->>'status'='DISPONIBLE',
                                    CASE WHEN observation.value->>'status'='DISPONIBLE' THEN (observation.value->>'value')::boolean ELSE NULL END);
                        END IF;
                    END LOOP;
                END IF;
            END LOOP;
        END LOOP;
        FOR entry IN SELECT x.value,x.ordinality FROM jsonb_array_elements(original.vulnerability_snapshot->'findings') WITH ORDINALITY x LOOP
            cid:=(SELECT c.component_id FROM analysis_components c WHERE c.analysis_id=aid
                AND c.purl_key=sca_identity_key(entry.value->>'componentPurl') AND c.purl=entry.value->>'componentPurl');
            -- Finding identifies a correlated identifier; preserve its first observed record and every original list position.
            vid:=(SELECT v.vulnerability_id FROM analysis_vulnerabilities v WHERE v.analysis_id=aid
                AND v.identity_key=sca_identity_key(entry.value->>'vulnerabilityId') AND v.external_id=entry.value->>'vulnerabilityId' ORDER BY v.ordinal LIMIT 1);
            INSERT INTO analysis_findings(analysis_id,ordinal,component_id,vulnerability_id) VALUES(aid,entry.ordinality,cid,vid)
                ON CONFLICT(analysis_id,component_id,vulnerability_id) DO NOTHING;
            INSERT INTO analysis_finding_occurrences VALUES(aid,entry.ordinality,
                (SELECT f.ordinal FROM analysis_findings f WHERE f.analysis_id=aid AND f.component_id=cid AND f.vulnerability_id=vid));
        END LOOP;
        FOR entry IN SELECT x.key,x.value FROM jsonb_each(original.vulnerability_snapshot->'componentQueries') x LOOP
            cid:=(SELECT c.component_id FROM analysis_components c WHERE c.analysis_id=aid AND c.purl_key=sca_identity_key(entry.key) AND c.purl=entry.key);
            eid:=sca_store_evidence(aid,entry.value);
            INSERT INTO analysis_component_queries VALUES(aid,cid,eid,entry.value->>'status'='DISPONIBLE');
            IF entry.value->>'status'='DISPONIBLE' THEN
                INSERT INTO analysis_query_matches(analysis_id,component_id,ordinal,identifier)
                    SELECT aid,cid,x.ordinality,x.value FROM jsonb_array_elements_text(entry.value->'value') WITH ORDINALITY x;
            END IF;
        END LOOP;
    END IF;

    -- JSONB compares object keys independently of ordering; collection order and original values remain exact.
    IF sca_relational_payload(aid) IS DISTINCT FROM sca_legacy_payload(aid) THEN
        RAISE EXCEPTION 'Stored analysis reconciliation failed' USING ERRCODE='23514';
    END IF;
    UPDATE analysis_record_state SET record_version=1,verified=true,checked_at=CURRENT_TIMESTAMP,failure_code=NULL WHERE analysis_id=aid;
    RETURN true;
END $$;

CREATE FUNCTION sca_reconcile_batch(batch_size integer) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE selected_id uuid; converted integer:=0;
BEGIN
    IF batch_size IS NULL OR batch_size<1 OR batch_size>100 THEN RAISE EXCEPTION 'Batch size outside 1..100' USING ERRCODE='22023'; END IF;
    FOR selected_id IN
        SELECT a.id FROM analyses a LEFT JOIN analysis_record_state s ON s.analysis_id=a.id
        WHERE a.status<>'EN_EJECUCION' AND NOT COALESCE(s.verified,false)
        ORDER BY s.checked_at NULLS FIRST,a.created_at,a.id LIMIT batch_size FOR UPDATE OF a SKIP LOCKED
    LOOP
        BEGIN
            IF sca_reconcile_analysis(selected_id) THEN converted:=converted+1; END IF;
        EXCEPTION WHEN OTHERS THEN
            -- Roll back this record's entire conversion, preserve legacy data and store no sensitive payload/error text.
            INSERT INTO analysis_record_state(analysis_id,failure_code) VALUES(selected_id,SQLSTATE)
            ON CONFLICT(analysis_id) DO UPDATE SET verified=false,record_version=0,checked_at=CURRENT_TIMESTAMP,failure_code=EXCLUDED.failure_code;
        END;
    END LOOP;
    RETURN converted;
END $$;
