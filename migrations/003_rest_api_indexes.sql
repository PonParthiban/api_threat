-- 003: Add indexes supporting read-only REST API queries and pagination.

CREATE INDEX IF NOT EXISTS idx_pulses_modified_desc_id_desc
    ON public.pulses (modified DESC NULLS LAST, id DESC);

CREATE INDEX IF NOT EXISTS idx_indicators_pulse_active_id
    ON public.indicators (pulse_id, id)
    WHERE removed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_indicators_value_active
    ON public.indicators (indicator, pulse_id)
    WHERE removed_at IS NULL;
