package models

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

var (
	highImpactNameRegex = regexp.MustCompile(`(^|[^a-z0-9])(ransomware|zero-day|0day|worm|rce|wiper|backdoor)([^a-z0-9]|$)`)
	cveTagRegex         = regexp.MustCompile(`^cve-[0-9]{4}-[0-9]{4,7}$`)
	cveNameRegex        = regexp.MustCompile(`(^|[^a-z0-9])cve-[0-9]{4}-[0-9]{4,7}([^0-9]|$)`)
)

var highImpactExactTags = map[string]struct{}{
	"ransomware":            {},
	"wiper":                 {},
	"zero-day":              {},
	"0day":                  {},
	"worm":                  {},
	"self-propagating worm": {},
	"backdoor":              {},
	"supply-chain":          {},
	"supply chain":          {},
	"rce":                   {},
	"c2":                    {},
	"rat":                   {},
}

// SeverityClassification holds a deterministic heuristic threat assessment and supporting signals.
// It is NOT an official CVSS score and intentionally excludes TLP sharing restrictions.
type SeverityClassification struct {
	Severity string
	Score    int
	Reasons  []string
}

// IsValidSeverity reports whether raw (case-insensitive) is one of the canonical severity levels.
func IsValidSeverity(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown:
		return true
	default:
		return false
	}
}

// ClassifyPulseSeverity computes a deterministic heuristic threat severity assessment from stored pulse metadata.
// Note: This is a heuristic threat assessment, not an official CVSS score, and TLP (sharing restriction)
// is excluded from severity scoring. Returns "unknown" (score 0) when insufficient threat evidence exists.
func ClassifyPulseSeverity(pulse PulseRecord) SeverityClassification {
	score := 0
	reasons := make([]string, 0, 6)

	switch n := len(pulse.MalwareFamilies); {
	case n >= 3:
		score += 25
		reasons = append(reasons, fmt.Sprintf("%d malware families attributed (+25)", n))
	case n >= 1:
		score += 15
		reasons = append(reasons, fmt.Sprintf("%d malware family attributed (+15)", n))
	}

	switch n := len(pulse.AttackIDs); {
	case n >= 15:
		score += 25
		reasons = append(reasons, fmt.Sprintf("%d MITRE ATT&CK techniques mapped (+25)", n))
	case n >= 8:
		score += 20
		reasons = append(reasons, fmt.Sprintf("%d MITRE ATT&CK techniques mapped (+20)", n))
	case n >= 1:
		score += 10
		reasons = append(reasons, fmt.Sprintf("%d MITRE ATT&CK technique(s) mapped (+10)", n))
	}

	if strings.TrimSpace(pulse.Adversary) != "" {
		score += 10
		reasons = append(reasons, "Threat adversary attributed (+10)")
	}

	nameLower := strings.ToLower(pulse.Name)
	hasHighImpact := highImpactNameRegex.MatchString(nameLower)
	hasCVE := cveNameRegex.MatchString(nameLower)
	for _, rawTag := range pulse.Tags {
		norm := strings.ToLower(strings.TrimSpace(rawTag))
		if norm == "" {
			continue
		}
		if _, ok := highImpactExactTags[norm]; ok {
			hasHighImpact = true
		}
		if cveTagRegex.MatchString(norm) {
			hasCVE = true
		}
	}

	if hasHighImpact {
		score += 20
		reasons = append(reasons, "High-impact threat category signal (+20)")
	}
	if hasCVE {
		score += 20
		reasons = append(reasons, "CVE reference detected — heuristic signal, not a CVSS score (+20)")
	}

	level := SeverityUnknown
	switch {
	case score == 0:
		level = SeverityUnknown
		reasons = []string{"Insufficient threat evidence on pulse record"}
	case score >= 65:
		level = SeverityCritical
	case score >= 45:
		level = SeverityHigh
	case score >= 25:
		level = SeverityMedium
	default:
		level = SeverityLow
	}

	return SeverityClassification{
		Severity: level,
		Score:    score,
		Reasons:  reasons,
	}
}

// PopulatePulseSeverity assigns deterministic severity fields onto rec.
func PopulatePulseSeverity(rec *PulseRecord) {
	if rec == nil {
		return
	}
	res := ClassifyPulseSeverity(*rec)
	rec.Severity = res.Severity
	rec.SeverityScore = res.Score
	rec.SeverityReasons = res.Reasons
}

// PulseSeverityScoreSQL returns the exact PostgreSQL heuristic integer score expression matching ClassifyPulseSeverity.
// Note: This computes a heuristic threat assessment (not an official CVSS score) and ignores TLP markings.
func PulseSeverityScoreSQL(alias string) string {
	return fmt.Sprintf(`(
		CASE WHEN COALESCE(array_length(%[1]s.malware_families, 1), 0) >= 3 THEN 25
		     WHEN COALESCE(array_length(%[1]s.malware_families, 1), 0) >= 1 THEN 15
		     ELSE 0 END
		+ CASE WHEN COALESCE(array_length(%[1]s.attack_ids, 1), 0) >= 15 THEN 25
		       WHEN COALESCE(array_length(%[1]s.attack_ids, 1), 0) >= 8 THEN 20
		       WHEN COALESCE(array_length(%[1]s.attack_ids, 1), 0) >= 1 THEN 10
		       ELSE 0 END
		+ CASE WHEN TRIM(COALESCE(%[1]s.adversary, '')) <> '' THEN 10 ELSE 0 END
		+ CASE WHEN EXISTS (SELECT 1 FROM unnest(%[1]s.tags) AS ht WHERE LOWER(TRIM(ht)) ~ '^(ransomware|wiper|zero-day|0day|worm|self-propagating worm|backdoor|supply-chain|supply chain|rce|c2|rat)$')
		         OR LOWER(COALESCE(%[1]s.name, '')) ~ '(^|[^a-z0-9])(ransomware|zero-day|0day|worm|rce|wiper|backdoor)([^a-z0-9]|$)'
		       THEN 20 ELSE 0 END
		+ CASE WHEN EXISTS (SELECT 1 FROM unnest(%[1]s.tags) AS ct WHERE LOWER(TRIM(ct)) ~ '^cve-[0-9]{4}-[0-9]{4,7}$')
		         OR LOWER(COALESCE(%[1]s.name, '')) ~ '(^|[^a-z0-9])cve-[0-9]{4}-[0-9]{4,7}([^0-9]|$)'
		       THEN 20 ELSE 0 END
	)`, alias)
}

// PulseSeverityLabelSQL returns the exact PostgreSQL heuristic severity label expression matching ClassifyPulseSeverity.
func PulseSeverityLabelSQL(alias string) string {
	scoreExpr := PulseSeverityScoreSQL(alias)
	return fmt.Sprintf(`(
		CASE WHEN %[1]s = 0 THEN 'unknown'
		     WHEN %[1]s >= 65 THEN 'critical'
		     WHEN %[1]s >= 45 THEN 'high'
		     WHEN %[1]s >= 25 THEN 'medium'
		     ELSE 'low' END
	)`, scoreExpr)
}
