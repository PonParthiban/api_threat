package models

import "testing"

func TestClassifyPulseSeverity_RulesAndUnknownFallback(t *testing.T) {
	// Zero threat evidence -> unknown (never fabricated).
	unk := ClassifyPulseSeverity(PulseRecord{
		ID:   "p-empty",
		Name: "Weekly telemetry summary",
		TLP:  "white",
	})
	if unk.Severity != SeverityUnknown || unk.Score != 0 {
		t.Fatalf("expected unknown with score 0 for insufficient evidence, got %+v", unk)
	}

	// Adversary attribution only (+10) -> low.
	low := ClassifyPulseSeverity(PulseRecord{
		ID:        "p-low",
		Name:      "Observable feed update",
		Adversary: "FIN7",
	})
	if low.Severity != SeverityLow || low.Score != 10 {
		t.Fatalf("expected low (10), got %+v", low)
	}

	// Malware (+15) + 1 ATT&CK (+10) -> medium (25).
	med := ClassifyPulseSeverity(PulseRecord{
		ID:              "p-med",
		Name:            "Malware bulletin",
		MalwareFamilies: []string{"AgentTesla"},
		AttackIDs:       []string{"T1566"},
	})
	if med.Severity != SeverityMedium || med.Score != 25 {
		t.Fatalf("expected medium (25), got %+v", med)
	}

	// Malware (+15) + high-impact ransomware (+20) + 1 ATT&CK (+10) -> high (45).
	high := ClassifyPulseSeverity(PulseRecord{
		ID:              "p-high",
		Name:            "Ransomware wave",
		MalwareFamilies: []string{"LockBit"},
		AttackIDs:       []string{"T1486"},
	})
	if high.Severity != SeverityHigh || high.Score != 45 {
		t.Fatalf("expected high (45), got %+v", high)
	}

	// 3+ malware (+25) + 15 ATT&CK (+25) + CVE reference (+20) + Adversary (+10) -> critical (80).
	crit := ClassifyPulseSeverity(PulseRecord{
		ID:              "p-crit",
		Name:            "APT intrusion with CVE-2026-142748",
		Adversary:       "Lazarus",
		MalwareFamilies: []string{"Cobalt Strike", "Mimikatz", "ShadowPad"},
		AttackIDs: []string{
			"T1001", "T1003", "T1005", "T1018", "T1021",
			"T1027", "T1033", "T1046", "T1047", "T1053",
			"T1059", "T1070", "T1071", "T1082", "T1105",
		},
	})
	if crit.Severity != SeverityCritical || crit.Score != 80 {
		t.Fatalf("expected critical (80), got %+v", crit)
	}

	if !IsValidSeverity("CRITICAL") || !IsValidSeverity("unknown") || IsValidSeverity("extreme") {
		t.Fatal("unexpected IsValidSeverity behavior")
	}
}

func TestClassifyPulseSeverity_IgnoresTLP(t *testing.T) {
	// TLP is a sharing restriction, not threat severity: even TLP:RED alone must yield unknown (0).
	for _, tlp := range []string{"", "white", "green", "amber", "amber+strict", "red"} {
		res := ClassifyPulseSeverity(PulseRecord{
			ID:   "p-tlp-only",
			Name: "Weekly telemetry summary",
			TLP:  tlp,
		})
		if res.Severity != SeverityUnknown || res.Score != 0 || len(res.Reasons) != 1 || res.Reasons[0] != "Insufficient threat evidence on pulse record" {
			t.Fatalf("expected TLP=%q alone to yield unknown/0, got %+v", tlp, res)
		}
	}

	// Identical threat signals must produce the exact same heuristic score/severity/reasons across all TLP values.
	base := PulseRecord{
		ID:              "p-tlp-invariant",
		Name:            "CVE-2026-142748 exploitation bulletin",
		Adversary:       "APT28",
		MalwareFamilies: []string{"Zebrocy"},
		AttackIDs:       []string{"T1566"},
	}
	want := ClassifyPulseSeverity(base)
	if want.Severity != SeverityHigh || want.Score != 55 {
		t.Fatalf("expected baseline high (55), got %+v", want)
	}
	for _, tlp := range []string{"white", "green", "amber", "amber+strict", "red"} {
		candidate := base
		candidate.TLP = tlp
		got := ClassifyPulseSeverity(candidate)
		if got.Severity != want.Severity || got.Score != want.Score || len(got.Reasons) != len(want.Reasons) {
			t.Fatalf("TLP=%q changed severity: want %+v, got %+v", tlp, want, got)
		}
		for i := range want.Reasons {
			if got.Reasons[i] != want.Reasons[i] {
				t.Fatalf("TLP=%q changed reason[%d]: want %q, got %q", tlp, i, want.Reasons[i], got.Reasons[i])
			}
		}
	}
}
