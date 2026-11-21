ALTER TABLE analyses ADD COLUMN interpretation_snapshot JSONB;
ALTER TABLE analyses DROP CONSTRAINT analyses_status_check;
ALTER TABLE analyses ADD CONSTRAINT analyses_status_check
    CHECK (status IN ('EN_COLA','EN_EJECUCION','FINALIZADO','COMPLETO','PARCIAL','FALLIDO'));
COMMENT ON COLUMN analyses.interpretation_snapshot IS 'Interpretación guardada y expediente de evidencias; consultar no ejecuta inferencia. Null no equivale a análisis de riesgo cero.';
