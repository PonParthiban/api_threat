package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"alienvault-collector/internal/models"

	ch "github.com/ClickHouse/clickhouse-go/v2"
)

const cveRegexPattern = `^cve-[0-9]{4}-[0-9]{4,7}$`

// CVETrends returns top observed CVEs, pulse CVE timeline buckets, and honest CVSS availability
// using deduplicated pulse tags, pulse names, and active (non-soft-deleted) indicators.
func (s *Store) CVETrends(ctx context.Context, days, limit int) (models.CVETrendsReport, error) {
	out := models.CVETrendsReport{
		TopCVEs:              make([]models.CategoryCount, 0),
		Timeline:             make([]models.TimelinePoint, 0),
		Granularity:          timelineGranularity(days),
		CVSSAvailable:        false,
		CVSSNote:             "No official CVSS scores are stored in AlienVault OTX pulse or indicator records; showing observed CVE reference activity without fabricated severity ratings.",
		SeverityDistribution: make([]models.CategoryCount, 0),
	}
	if s == nil || s.conn == nil {
		return out, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 10
	}

	windowFilter, queryArgs := pulseWindowClause(days)
	cveCTE := dedupCVEObservationsCTE(windowFilter)

	summaryQuery := fmt.Sprintf(`%s
	SELECT
		toInt64(uniqExact(pulse_id)) AS pulses_with_cves,
		toInt64(uniqExact(cve)) AS distinct_cves,
		toInt64(count()) AS total_observations
	FROM dedup_cves`, cveCTE)

	var pulsesWithCVEs, distinctCVEs, totalObs int64
	if err := s.conn.QueryRow(ctx, summaryQuery, queryArgs...).Scan(&pulsesWithCVEs, &distinctCVEs, &totalObs); err != nil {
		return out, fmt.Errorf("query CVE summary: %w", err)
	}
	out.PulsesWithCVEs = pulsesWithCVEs
	out.DistinctCVECount = distinctCVEs
	out.TotalCVEObservations = totalObs

	topArgs := append([]any(nil), queryArgs...)
	topArgs = append(topArgs, ch.Named("limit", limit))
	topQuery := fmt.Sprintf(`%s
	SELECT
		cve AS name,
		toInt64(uniqExact(pulse_id)) AS cnt
	FROM dedup_cves
	GROUP BY cve
	ORDER BY cnt DESC, cve ASC
	LIMIT @limit`, cveCTE)

	topRows, err := s.conn.Query(ctx, topQuery, topArgs...)
	if err != nil {
		return out, fmt.Errorf("query top CVEs: %w", err)
	}
	topCVEs, err := scanCategoryCounts(topRows, "top CVEs")
	topRows.Close()
	if err != nil {
		return out, err
	}
	out.TopCVEs = topCVEs

	bucketExpr := "formatDateTime(toStartOfMonth(activity_at), '%Y-%m', 'UTC')"
	if days > 0 && days <= 90 {
		bucketExpr = "formatDateTime(toStartOfDay(activity_at), '%Y-%m-%d', 'UTC')"
	}

	tlQuery := fmt.Sprintf(`%s
	SELECT
		%s AS bucket_date,
		toInt64(uniqExact(pulse_id)) AS cnt
	FROM dedup_cves
	GROUP BY bucket_date
	ORDER BY bucket_date ASC`, cveCTE, bucketExpr)

	tlRows, err := s.conn.Query(ctx, tlQuery, queryArgs...)
	if err != nil {
		return out, fmt.Errorf("query CVE timeline: %w", err)
	}
	defer tlRows.Close()

	for tlRows.Next() {
		var pt models.TimelinePoint
		if err := tlRows.Scan(&pt.Date, &pt.Count); err != nil {
			return out, fmt.Errorf("scan CVE timeline row: %w", err)
		}
		out.Timeline = append(out.Timeline, pt)
	}
	if err := tlRows.Err(); err != nil {
		return out, fmt.Errorf("iterate CVE timeline rows: %w", err)
	}

	return out, nil
}

// AttackAnalytics returns MITRE ATT&CK techniques grouped by canonical primary tactic and top
// technique frequencies with deduplicated pulse counts within the selected window.
func (s *Store) AttackAnalytics(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error) {
	out := models.AttackAnalyticsReport{
		Tactics:       make([]models.AttackTacticGroup, 0),
		TopTechniques: make([]models.AttackTechniqueStat, 0),
		MappingNote:   "Grouped by primary MITRE ATT&CK Enterprise tactic (sub-techniques resolve to parent IDs; unrecognized IDs fall under Other / Unmapped).",
	}
	if s == nil || s.conn == nil {
		return out, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 10
	}

	windowFilter, queryArgs := pulseWindowClause(days)
	transformExpr := buildAttackTacticTransformSQL("base_id")

	baseCTE := fmt.Sprintf(`WITH
		pulses AS (
			SELECT
				pulse_id,
				argMax(attack_ids, version) AS attack_ids,
				argMax(activity_at, version) AS activity_at
			FROM analytics_pulses
			GROUP BY pulse_id
			%s
		),
		expanded AS (
			SELECT DISTINCT
				pulse_id,
				upperUTF8(trimBoth(raw_att)) AS attack_id,
				splitByChar('.', upperUTF8(trimBoth(raw_att)))[1] AS base_id
			FROM pulses
			ARRAY JOIN attack_ids AS raw_att
			WHERE trimBoth(raw_att) != ''
		),
		tagged AS (
			SELECT
				pulse_id,
				attack_id,
				%s AS tactic
			FROM expanded
		)`, windowFilter, transformExpr)

	var totalMapped, distinctTech int64
	summaryQuery := fmt.Sprintf(`%s
	SELECT
		toInt64(uniqExact(pulse_id)) AS total_mapped_pulses,
		toInt64(uniqExact(attack_id)) AS distinct_techniques
	FROM tagged`, baseCTE)
	if err := s.conn.QueryRow(ctx, summaryQuery, queryArgs...).Scan(&totalMapped, &distinctTech); err != nil {
		return out, fmt.Errorf("query ATT&CK summary: %w", err)
	}
	out.TotalMappedPulses = totalMapped
	out.DistinctTechniques = distinctTech

	tacticQuery := fmt.Sprintf(`%s
	SELECT
		tactic,
		toInt64(uniqExact(pulse_id)) AS pulse_cnt,
		toInt64(uniqExact(attack_id)) AS tech_cnt
	FROM tagged
	GROUP BY tactic
	ORDER BY pulse_cnt DESC, tech_cnt DESC, tactic ASC`, baseCTE)

	tacticRows, err := s.conn.Query(ctx, tacticQuery, queryArgs...)
	if err != nil {
		return out, fmt.Errorf("query ATT&CK tactics: %w", err)
	}
	tacticIdx := make(map[string]int)
	for tacticRows.Next() {
		var grp models.AttackTacticGroup
		grp.Techniques = make([]models.AttackTechniqueStat, 0)
		if err := tacticRows.Scan(&grp.Tactic, &grp.PulseCount, &grp.TechniqueCount); err != nil {
			tacticRows.Close()
			return out, fmt.Errorf("scan ATT&CK tactic row: %w", err)
		}
		tacticIdx[grp.Tactic] = len(out.Tactics)
		out.Tactics = append(out.Tactics, grp)
	}
	if err := tacticRows.Err(); err != nil {
		tacticRows.Close()
		return out, fmt.Errorf("iterate ATT&CK tactic rows: %w", err)
	}
	tacticRows.Close()

	techQuery := fmt.Sprintf(`%s
	SELECT
		attack_id,
		tactic,
		toInt64(uniqExact(pulse_id)) AS pulse_cnt
	FROM tagged
	GROUP BY attack_id, tactic
	ORDER BY pulse_cnt DESC, attack_id ASC
	LIMIT 250`, baseCTE)

	techRows, err := s.conn.Query(ctx, techQuery, queryArgs...)
	if err != nil {
		return out, fmt.Errorf("query ATT&CK techniques: %w", err)
	}
	defer techRows.Close()

	const maxTechPerTactic = 5
	for techRows.Next() {
		var stat models.AttackTechniqueStat
		if err := techRows.Scan(&stat.AttackID, &stat.Tactic, &stat.PulseCount); err != nil {
			return out, fmt.Errorf("scan ATT&CK technique row: %w", err)
		}
		name, mappedTactic := models.LookupAttackMetadata(stat.AttackID)
		stat.Name = name
		if stat.Tactic == "" {
			stat.Tactic = mappedTactic
		}
		if len(out.TopTechniques) < limit {
			out.TopTechniques = append(out.TopTechniques, stat)
		}
		if idx, ok := tacticIdx[stat.Tactic]; ok && len(out.Tactics[idx].Techniques) < maxTechPerTactic {
			out.Tactics[idx].Techniques = append(out.Tactics[idx].Techniques, stat)
		}
	}
	if err := techRows.Err(); err != nil {
		return out, fmt.Errorf("iterate ATT&CK technique rows: %w", err)
	}

	return out, nil
}

// IOCActivity summarizes newly observed, recurring, and inactive (soft-deleted) indicators
// computed cleanly from deduplicated pulse_indicators (argMax version) within the selected window.
func (s *Store) IOCActivity(ctx context.Context, days, limit int) (models.IOCActivityReport, error) {
	newWindowDays := days
	if newWindowDays <= 0 {
		newWindowDays = 30
	}
	out := models.IOCActivityReport{
		NewWindowDays: newWindowDays,
		ActivityNote:  fmt.Sprintf("Newly observed counts distinct active indicators first seen in the last %dd; recurring indicators span >=2 distinct pulses; inactive reflects soft-deleted records.", newWindowDays),
		TopRecurring:  make([]models.RecurringIndicatorStat, 0),
	}
	if s == nil || s.conn == nil {
		return out, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 10
	}

	inWindowExpr := "toUInt8(1)"
	queryArgs := []any{
		ch.Named("newDays", newWindowDays),
		ch.Named("limit", limit),
	}
	if days > 0 {
		inWindowExpr = "toUInt8(p.activity_at >= now64(3, 'UTC') - toIntervalDay(toInt32(@days)))"
		queryArgs = append(queryArgs, ch.Named("days", days))
	}

	baseCTE := fmt.Sprintf(`WITH
		pulses AS (
			SELECT pulse_id, argMax(activity_at, version) AS activity_at
			FROM analytics_pulses
			GROUP BY pulse_id
		),
		dedup_ind AS (
			SELECT
				pulse_id,
				indicator_id,
				argMax(indicator, version) AS indicator,
				argMax(type, version) AS type,
				argMax(is_deleted, version) AS is_deleted
			FROM pulse_indicators
			GROUP BY pulse_id, indicator_id
		),
		joined AS (
			SELECT
				d.pulse_id AS pulse_id,
				trimBoth(d.indicator) AS raw_indicator,
				lowerUTF8(trimBoth(d.indicator)) AS norm_indicator,
				d.type AS type,
				d.is_deleted AS is_deleted,
				p.activity_at AS activity_at,
				%s AS in_window
			FROM dedup_ind d
			INNER JOIN pulses p ON p.pulse_id = d.pulse_id
			WHERE trimBoth(d.indicator) != ''
		)`, inWindowExpr)

	countsQuery := fmt.Sprintf(`%s
	SELECT
		toInt64(countIf(is_deleted = 0 AND in_window = 1)) AS total_active_records,
		toInt64(countIf(is_deleted = 1 AND in_window = 1)) AS inactive_soft_deleted
	FROM joined`, baseCTE)

	if err := s.conn.QueryRow(ctx, countsQuery, queryArgs...).Scan(&out.TotalActiveRecords, &out.InactiveSoftDeleted); err != nil {
		return out, fmt.Errorf("query IOC activity record counts: %w", err)
	}

	distinctQuery := fmt.Sprintf(`%s,
	per_ioc AS (
		SELECT
			norm_indicator,
			uniqExact(pulse_id) AS pulse_cnt,
			min(activity_at) AS first_seen,
			max(in_window) AS active_in_window
		FROM joined
		WHERE is_deleted = 0
		GROUP BY norm_indicator
		HAVING active_in_window = 1
	)
	SELECT
		toInt64(count()) AS distinct_active,
		toInt64(countIf(first_seen >= now64(3, 'UTC') - toIntervalDay(toInt32(@newDays)))) AS newly_observed,
		toInt64(countIf(pulse_cnt >= 2)) AS recurring_cnt,
		toInt64(countIf(pulse_cnt = 1)) AS single_pulse_cnt
	FROM per_ioc`, baseCTE)

	if err := s.conn.QueryRow(ctx, distinctQuery, queryArgs...).Scan(
		&out.DistinctActiveCount,
		&out.NewlyObservedCount,
		&out.RecurringCount,
		&out.SinglePulseCount,
	); err != nil {
		return out, fmt.Errorf("query IOC distinct lifecycle counts: %w", err)
	}

	topQuery := fmt.Sprintf(`%s
	SELECT
		any(raw_indicator) AS indicator,
		any(type) AS type,
		toInt64(uniqExact(pulse_id)) AS pulse_cnt,
		min(activity_at) AS first_seen,
		max(activity_at) AS last_seen,
		max(in_window) AS active_in_window
	FROM joined
	WHERE is_deleted = 0
	GROUP BY norm_indicator
	HAVING active_in_window = 1 AND pulse_cnt >= 2
	ORDER BY pulse_cnt DESC, last_seen DESC, indicator ASC
	LIMIT @limit`, baseCTE)

	rows, err := s.conn.Query(ctx, topQuery, queryArgs...)
	if err != nil {
		return out, fmt.Errorf("query top recurring IOCs: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			item        models.RecurringIndicatorStat
			first, last time.Time
			inWin       uint8
		)
		if err := rows.Scan(&item.Indicator, &item.Type, &item.PulseCount, &first, &last, &inWin); err != nil {
			return out, fmt.Errorf("scan recurring IOC row: %w", err)
		}
		item.FirstSeen = first.UTC().Format(time.RFC3339)
		item.LastSeen = last.UTC().Format(time.RFC3339)
		out.TopRecurring = append(out.TopRecurring, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("iterate recurring IOC rows: %w", err)
	}

	return out, nil
}

// ThreatCorrelation discovers cross-pulse relationships inside ClickHouse based on shared active IOCs,
// normalized malware families, CVEs, and MITRE ATT&CK techniques within the selected date window.
func (s *Store) ThreatCorrelation(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error) {
	out := models.ThreatCorrelationReport{
		TopPairs: make([]models.CorrelatedPulsePair, 0),
	}
	if s == nil || s.conn == nil {
		return out, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 10
	}

	windowFilter, queryArgs := pulseWindowClause(days)
	queryArgs = append(queryArgs, ch.Named("limit", limit))

	sharedCTE := fmt.Sprintf(`WITH
		pulses AS (
			SELECT
				pulse_id,
				argMax(name, version) AS name,
				argMax(activity_at, version) AS activity_at,
				argMax(tags, version) AS tags,
				argMax(malware_families, version) AS malware_families,
				argMax(attack_ids, version) AS attack_ids
			FROM analytics_pulses
			GROUP BY pulse_id
			%s
		),
		active_iocs AS (
			SELECT DISTINCT
				d.pulse_id AS pulse_id,
				lowerUTF8(trimBoth(d.indicator)) AS val
			FROM (
				SELECT
					pulse_id,
					indicator_id,
					argMax(indicator, version) AS indicator,
					argMax(is_deleted, version) AS is_deleted
				FROM pulse_indicators
				GROUP BY pulse_id, indicator_id
			) d
			INNER JOIN pulses p ON p.pulse_id = d.pulse_id
			WHERE d.is_deleted = 0 AND trimBoth(d.indicator) != ''
		),
		ioc_groups AS (
			SELECT val, groupArray(DISTINCT pulse_id) AS pids
			FROM active_iocs
			GROUP BY val
			HAVING length(pids) BETWEEN 2 AND 200
		),
		mal_norm AS (
			SELECT DISTINCT
				pulse_id,
				trimBoth(replaceRegexpOne(trimBoth(m), '(?i)[[:space:]]+-[[:space:]]+S[0-9]+$', '')) AS disp_mal,
				lowerUTF8(trimBoth(replaceRegexpOne(trimBoth(m), '(?i)[[:space:]]+-[[:space:]]+S[0-9]+$', ''))) AS norm_mal
			FROM pulses
			ARRAY JOIN malware_families AS m
			WHERE norm_mal != ''
		),
		mal_groups AS (
			SELECT norm_mal, groupArray(DISTINCT pulse_id) AS pids
			FROM mal_norm
			GROUP BY norm_mal
			HAVING length(pids) BETWEEN 2 AND 400
		),
		cve_pulse AS (
			SELECT DISTINCT pulse_id, upperUTF8(cve_hit) AS cve FROM (
				SELECT p.pulse_id, trimBoth(t) AS cve_hit
				FROM pulses p ARRAY JOIN p.tags AS t
				WHERE lowerUTF8(trimBoth(t)) ~ '%s'
				UNION ALL
				SELECT p.pulse_id, hit AS cve_hit
				FROM pulses p
				ARRAY JOIN extractAll(p.name, '(?i)(cve-[0-9]{4}-[0-9]{4,7})') AS hit
				UNION ALL
				SELECT ind.pulse_id, trimBoth(ind.indicator) AS cve_hit
				FROM (
					SELECT pulse_id, indicator_id, argMax(indicator, version) AS indicator, argMax(type, version) AS type, argMax(is_deleted, version) AS is_deleted
					FROM pulse_indicators
					GROUP BY pulse_id, indicator_id
				) ind
				INNER JOIN pulses p ON p.pulse_id = ind.pulse_id
				WHERE ind.is_deleted = 0
					AND (lowerUTF8(ind.type) = 'cve' OR lowerUTF8(trimBoth(ind.indicator)) ~ '%s')
			)
			WHERE trimBoth(cve_hit) != ''
		),
		cve_groups AS (
			SELECT cve, groupArray(DISTINCT pulse_id) AS pids
			FROM cve_pulse
			GROUP BY cve
			HAVING length(pids) >= 2
		),
		att_norm AS (
			SELECT DISTINCT
				pulse_id,
				upperUTF8(trimBoth(a)) AS att
			FROM pulses
			ARRAY JOIN attack_ids AS a
			WHERE trimBoth(a) != ''
		),
		att_groups AS (
			SELECT att, groupArray(DISTINCT pulse_id) AS pids
			FROM att_norm
			GROUP BY att
			HAVING length(pids) BETWEEN 2 AND 100
		),
		pulse_norm_arrays AS (
			SELECT
				p.pulse_id AS pulse_id,
				p.name AS name,
				coalesce(m.mals, []) AS mals,
				coalesce(c.cves, []) AS cves,
				arrayDistinct(arrayFilter(x -> x != '', arrayMap(x -> upperUTF8(trimBoth(x)), p.attack_ids))) AS atts
			FROM pulses p
			LEFT JOIN (
				SELECT pulse_id, groupArray(DISTINCT norm_mal) AS mals FROM mal_norm GROUP BY pulse_id
			) m ON m.pulse_id = p.pulse_id
			LEFT JOIN (
				SELECT pulse_id, groupArray(DISTINCT cve) AS cves FROM cve_pulse GROUP BY pulse_id
			) c ON c.pulse_id = p.pulse_id
		),
		seed_pairs AS (
			SELECT a AS p1, b AS p2, toInt64(count()) AS shared_iocs
			FROM ioc_groups ARRAY JOIN pids AS a ARRAY JOIN pids AS b
			WHERE a < b
			GROUP BY p1, p2
			UNION ALL
			SELECT a AS p1, b AS p2, toInt64(0) AS shared_iocs
			FROM mal_groups ARRAY JOIN pids AS a ARRAY JOIN pids AS b
			WHERE a < b
			GROUP BY p1, p2
			UNION ALL
			SELECT a AS p1, b AS p2, toInt64(0) AS shared_iocs
			FROM cve_groups ARRAY JOIN pids AS a ARRAY JOIN pids AS b
			WHERE a < b
			GROUP BY p1, p2
			UNION ALL
			SELECT a AS p1, b AS p2, toInt64(0) AS shared_iocs
			FROM att_groups ARRAY JOIN pids AS a ARRAY JOIN pids AS b
			WHERE a < b
			GROUP BY p1, p2
		),
		agg_pairs AS (
			SELECT p1, p2, max(shared_iocs) AS shared_iocs
			FROM seed_pairs
			GROUP BY p1, p2
		)`, windowFilter, cveRegexPattern, cveRegexPattern)

	summaryQuery := fmt.Sprintf(`%s
	SELECT
		toInt64((SELECT count() FROM agg_pairs)) AS total_pairs,
		toInt64((SELECT uniqExact(pulse_id) FROM active_iocs WHERE val IN (SELECT val FROM ioc_groups))) AS linked_iocs,
		toInt64((SELECT uniqExact(pulse_id) FROM mal_norm WHERE norm_mal IN (SELECT norm_mal FROM mal_norm GROUP BY norm_mal HAVING countDistinct(pulse_id) >= 2))) AS linked_mal,
		toInt64((SELECT uniqExact(pulse_id) FROM cve_pulse WHERE cve IN (SELECT cve FROM cve_groups))) AS linked_cves,
		toInt64((SELECT uniqExact(pulse_id) FROM att_norm WHERE att IN (SELECT att FROM att_norm GROUP BY att HAVING countDistinct(pulse_id) >= 2))) AS linked_att`, sharedCTE)

	if err := s.conn.QueryRow(ctx, summaryQuery, queryArgs...).Scan(
		&out.Summary.TotalPairs,
		&out.Summary.PulsesLinkedByIOCs,
		&out.Summary.PulsesLinkedByMalware,
		&out.Summary.PulsesLinkedByCVEs,
		&out.Summary.PulsesLinkedByAttack,
	); err != nil {
		return out, fmt.Errorf("query threat correlation summary: %w", err)
	}

	pairsQuery := fmt.Sprintf(`%s
	SELECT
		ap.p1,
		a.name,
		ap.p2,
		b.name,
		ap.shared_iocs,
		arrayIntersect(a.mals, b.mals) AS shared_mals,
		arrayIntersect(a.cves, b.cves) AS shared_cves,
		arrayIntersect(a.atts, b.atts) AS shared_atts,
		toInt64(
			ap.shared_iocs * 5
			+ length(arrayIntersect(a.mals, b.mals)) * 4
			+ length(arrayIntersect(a.cves, b.cves)) * 4
			+ length(arrayIntersect(a.atts, b.atts)) * 2
		) AS score
	FROM agg_pairs ap
	INNER JOIN pulse_norm_arrays a ON a.pulse_id = ap.p1
	INNER JOIN pulse_norm_arrays b ON b.pulse_id = ap.p2
	ORDER BY score DESC, ap.shared_iocs DESC, ap.p1 ASC, ap.p2 ASC
	LIMIT @limit`, sharedCTE)

	rows, err := s.conn.Query(ctx, pairsQuery, queryArgs...)
	if err != nil {
		return out, fmt.Errorf("query top correlated pulse pairs: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			pair        models.CorrelatedPulsePair
			sharedMals  []string
			sharedCVEs  []string
			sharedAtts  []string
		)
		if err := rows.Scan(
			&pair.PulseAID,
			&pair.PulseAName,
			&pair.PulseBID,
			&pair.PulseBName,
			&pair.SharedIOCCount,
			&sharedMals,
			&sharedCVEs,
			&sharedAtts,
			&pair.Score,
		); err != nil {
			return out, fmt.Errorf("scan correlated pulse pair row: %w", err)
		}
		pair.SharedMalware = limitSortedStrings(sharedMals, 5)
		pair.SharedCVEs = limitSortedStrings(sharedCVEs, 5)
		pair.SharedAttackIDs = limitSortedStrings(sharedAtts, 6)
		pair.SharedMalwareCount = int64(len(sharedMals))
		pair.SharedCVECount = int64(len(sharedCVEs))
		pair.SharedAttackCount = int64(len(sharedAtts))
		out.TopPairs = append(out.TopPairs, pair)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("iterate correlated pulse pair rows: %w", err)
	}

	return out, nil
}

func timelineGranularity(days int) string {
	if days == 0 || days > 90 {
		return "month"
	}
	return "day"
}

func pulseWindowClause(days int) (string, []any) {
	if days > 0 {
		return "HAVING activity_at >= now64(3, 'UTC') - toIntervalDay(toInt32(@days))", []any{ch.Named("days", days)}
	}
	return "", nil
}

func dedupCVEObservationsCTE(windowHaving string) string {
	return fmt.Sprintf(`WITH
		pulses AS (
			SELECT
				pulse_id,
				argMax(name, version) AS name,
				argMax(activity_at, version) AS activity_at,
				argMax(tags, version) AS tags
			FROM analytics_pulses
			GROUP BY pulse_id
			%s
		),
		dedup_cves AS (
			SELECT DISTINCT pulse_id, cve, activity_at FROM (
				SELECT p.pulse_id AS pulse_id, upperUTF8(trimBoth(t)) AS cve, p.activity_at AS activity_at
				FROM pulses p
				ARRAY JOIN p.tags AS t
				WHERE lowerUTF8(trimBoth(t)) ~ '%s'
				UNION ALL
				SELECT p.pulse_id AS pulse_id, upperUTF8(hit) AS cve, p.activity_at AS activity_at
				FROM pulses p
				ARRAY JOIN extractAll(p.name, '(?i)(cve-[0-9]{4}-[0-9]{4,7})') AS hit
				UNION ALL
				SELECT ind.pulse_id AS pulse_id, upperUTF8(trimBoth(ind.indicator)) AS cve, p.activity_at AS activity_at
				FROM (
					SELECT
						pulse_id,
						indicator_id,
						argMax(indicator, version) AS indicator,
						argMax(type, version) AS type,
						argMax(is_deleted, version) AS is_deleted
					FROM pulse_indicators
					GROUP BY pulse_id, indicator_id
				) ind
				INNER JOIN pulses p ON p.pulse_id = ind.pulse_id
				WHERE ind.is_deleted = 0
					AND (lowerUTF8(ind.type) = 'cve' OR lowerUTF8(trimBoth(ind.indicator)) ~ '%s')
			)
			WHERE trimBoth(cve) != ''
		)`, windowHaving, cveRegexPattern, cveRegexPattern)
}

func buildAttackTacticTransformSQL(colExpr string) string {
	keys := make([]string, 0, len(models.CanonicalAttackTaxonomy))
	vals := make([]string, 0, len(models.CanonicalAttackTaxonomy))
	for _, entry := range models.CanonicalAttackTaxonomy {
		keys = append(keys, "'"+strings.ReplaceAll(entry.ID, "'", "")+"'")
		vals = append(vals, "'"+strings.ReplaceAll(entry.Tactic, "'", "")+"'")
	}
	return fmt.Sprintf(
		"transform(%s, [%s], [%s], '%s')",
		colExpr,
		strings.Join(keys, ", "),
		strings.Join(vals, ", "),
		models.UnmappedAttackTactic,
	)
}

func limitSortedStrings(items []string, capN int) []string {
	if len(items) == 0 {
		return []string{}
	}
	cp := append([]string(nil), items...)
	sort.Strings(cp)
	if len(cp) > capN {
		cp = cp[:capN]
	}
	return cp
}
