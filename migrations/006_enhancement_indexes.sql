-- 006: Add GIN and expression indexes for malware, MITRE ATT&CK, author filtering, and related-pulse lookups.

CREATE INDEX IF NOT EXISTS idx_pulses_malware_families_gin
    ON public.pulses USING GIN (malware_families);

CREATE INDEX IF NOT EXISTS idx_pulses_attack_ids_gin
    ON public.pulses USING GIN (attack_ids);

CREATE INDEX IF NOT EXISTS idx_pulses_lower_trim_author
    ON public.pulses (LOWER(TRIM(COALESCE(author_name, ''))));
