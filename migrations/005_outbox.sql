-- 005: Add transactional outbox table for at-least-once Redpanda/Kafka event publishing.

CREATE TABLE IF NOT EXISTS public.outbox_events (
    id BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    pulse_id TEXT NOT NULL REFERENCES public.pulses(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT NOW(),
    sent_at timestamp with time zone,
    attempts integer NOT NULL DEFAULT 0,
    last_error text,
    next_attempt_at timestamp with time zone NOT NULL DEFAULT NOW(),
    CONSTRAINT outbox_events_event_type_check CHECK (event_type IN ('pulse.created', 'pulse.updated'))
);

CREATE INDEX IF NOT EXISTS idx_outbox_events_unsent_pulse_id
    ON public.outbox_events (pulse_id, id)
    WHERE sent_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_outbox_events_pending_due
    ON public.outbox_events (next_attempt_at, id)
    WHERE sent_at IS NULL;
