-- 002: Add indicator soft-deletion, indicator state hash, and persistent collection checkpoints.

ALTER TABLE public.pulses
    ADD COLUMN IF NOT EXISTS indicators_hash text;

ALTER TABLE public.indicators
    ADD COLUMN IF NOT EXISTS removed_at timestamp with time zone;

CREATE INDEX IF NOT EXISTS idx_indicators_pulse_active
    ON public.indicators (pulse_id)
    WHERE removed_at IS NULL;

CREATE TABLE IF NOT EXISTS public.collector_checkpoints (
    source text NOT NULL,
    last_modified_since timestamp with time zone NOT NULL,
    soft_delete_enabled boolean NOT NULL DEFAULT false,
    updated_at timestamp with time zone NOT NULL DEFAULT NOW(),
    CONSTRAINT collector_checkpoints_pkey PRIMARY KEY (source)
);
