-- ClickHouse Stage 7 analytics schema.
-- ReplacingMergeTree(version) collapses rows with matching natural keys asynchronously during
-- background merges, keeping the highest version. All read queries also aggregate by natural key
-- with argMax(..., version) so duplicates, older replays, and newly soft-deleted rows never
-- inflate counts even before merges complete.

CREATE TABLE IF NOT EXISTS analytics_pulses (
    pulse_id String,
    name String,
    tlp String,
    activity_at DateTime64(3, 'UTC'),
    created_at Nullable(DateTime64(3, 'UTC')),
    modified_at Nullable(DateTime64(3, 'UTC')),
    tags Array(String),
    targeted_countries Array(String),
    industries Array(String),
    malware_families Array(String),
    attack_ids Array(String),
    adversary String,
    indicator_count UInt32,
    version UInt64,
    synced_at DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (pulse_id);

CREATE TABLE IF NOT EXISTS pulse_indicators (
    pulse_id String,
    indicator_id Int64,
    indicator String,
    type String,
    is_deleted UInt8,
    created_at Nullable(DateTime64(3, 'UTC')),
    version UInt64,
    synced_at DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (pulse_id, indicator_id);

CREATE TABLE IF NOT EXISTS analytics_sync_state (
    job_name String,
    last_pulse_id String,
    completed UInt8,
    version UInt64,
    updated_at DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (job_name);
