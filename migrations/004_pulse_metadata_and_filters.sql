-- 004: Add pulse metadata arrays/adversary, filter indexes, and metadata backfill tracking.

ALTER TABLE public.pulses
    ADD COLUMN IF NOT EXISTS tags text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS targeted_countries text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS industries text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS malware_families text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS attack_ids text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS adversary text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS metadata_hash text;

ALTER TABLE public.collector_checkpoints
    ADD COLUMN IF NOT EXISTS metadata_backfilled boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS idx_pulses_tags_gin
    ON public.pulses USING GIN (tags);

CREATE INDEX IF NOT EXISTS idx_pulses_countries_gin
    ON public.pulses USING GIN (targeted_countries);

CREATE INDEX IF NOT EXISTS idx_pulses_industries_gin
    ON public.pulses USING GIN (industries);

CREATE INDEX IF NOT EXISTS idx_indicators_lower_type_active
    ON public.indicators (LOWER(type), pulse_id)
    WHERE removed_at IS NULL AND type IS NOT NULL AND type <> '';
