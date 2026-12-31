-- 007: Add collected_at TIMESTAMPTZ to pulses and durable collection_status tracking.
-- Safe, non-destructive migration: preserves all existing rows and constraints.

ALTER TABLE public.pulses
    ADD COLUMN IF NOT EXISTS collected_at timestamp with time zone;

CREATE TABLE IF NOT EXISTS public.collection_status (
    source text NOT NULL,
    last_run_started_at timestamp with time zone,
    last_run_finished_at timestamp with time zone,
    last_success_at timestamp with time zone,
    last_status text NOT NULL DEFAULT 'idle',
    last_error text NOT NULL DEFAULT '',
    pulses_fetched integer NOT NULL DEFAULT 0,
    pulses_inserted integer NOT NULL DEFAULT 0,
    pulses_updated integer NOT NULL DEFAULT 0,
    pulses_unchanged integer NOT NULL DEFAULT 0,
    pulses_failed integer NOT NULL DEFAULT 0,
    updated_at timestamp with time zone NOT NULL DEFAULT NOW(),
    CONSTRAINT collection_status_pkey PRIMARY KEY (source),
    CONSTRAINT collection_status_status_check CHECK (last_status IN ('idle', 'running', 'ok', 'error'))
);
