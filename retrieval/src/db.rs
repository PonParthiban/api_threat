use std::collections::HashMap;

use tokio_postgres::{Config, NoTls};

use crate::index::PulseInput;

/// Connects with read-only credentials and loads all pulses + active indicators.
pub async fn load_pulses_from_pg(database_url: &str) -> Result<Vec<PulseInput>, String> {
    let pg_cfg: Config = database_url
        .parse()
        .map_err(|e| format!("parse postgres URL: {e}"))?;

    let (client, connection) = pg_cfg
        .connect(NoTls)
        .await
        .map_err(|e| format!("connect postgres: {e}"))?;

    tokio::spawn(async move {
        if let Err(err) = connection.await {
            eprintln!("retrieval postgres connection error: {err}");
        }
    });

    let pulse_rows = client
        .query(
            "SELECT
                p.id,
                COALESCE(p.name, ''),
                COALESCE(p.description, ''),
                p.tags,
                p.targeted_countries,
                p.industries,
                p.malware_families,
                p.attack_ids,
                COALESCE(p.adversary, ''),
                COALESCE(EXTRACT(EPOCH FROM p.modified)::bigint, 0) AS modified_epoch,
                COALESCE(TO_CHAR(p.modified AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), '') AS modified_iso
             FROM public.pulses p",
            &[],
        )
        .await
        .map_err(|e| format!("query public.pulses: {e}"))?;

    let indicator_rows = client
        .query(
            "SELECT pulse_id, indicator
             FROM public.indicators
             WHERE removed_at IS NULL AND indicator IS NOT NULL AND TRIM(indicator) <> ''",
            &[],
        )
        .await
        .map_err(|e| format!("query public.indicators: {e}"))?;

    let mut indicators_by_pulse: HashMap<String, Vec<String>> =
        HashMap::with_capacity(pulse_rows.len());
    for row in indicator_rows {
        let pulse_id: String = row.get(0);
        let value: String = row.get(1);
        indicators_by_pulse
            .entry(pulse_id)
            .or_default()
            .push(value);
    }

    let mut pulses = Vec::with_capacity(pulse_rows.len());
    for row in pulse_rows {
        let id: String = row.get(0);
        let indicators = indicators_by_pulse.remove(&id).unwrap_or_default();
        pulses.push(PulseInput {
            id,
            name: row.get(1),
            description: row.get(2),
            tags: row.get(3),
            targeted_countries: row.get(4),
            industries: row.get(5),
            malware_families: row.get(6),
            attack_ids: row.get(7),
            adversary: row.get(8),
            modified_epoch: row.get(9),
            modified_iso: row.get(10),
            indicators,
        });
    }

    Ok(pulses)
}
