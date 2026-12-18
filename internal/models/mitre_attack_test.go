package models

import "testing"

func TestLookupAttackMetadata_SubtechniqueAndUnmappedFallback(t *testing.T) {
	name, tactic := LookupAttackMetadata(" t1059.001 ")
	if name != "Command and Scripting Interpreter" || tactic != "Execution" {
		t.Fatalf("unexpected metadata for T1059.001: name=%q tactic=%q", name, tactic)
	}

	nameExact, tacticExact := LookupAttackMetadata("T1486")
	if nameExact != "Data Encrypted for Impact" || tacticExact != "Impact" {
		t.Fatalf("unexpected metadata for T1486: name=%q tactic=%q", nameExact, tacticExact)
	}

	nameUnknown, tacticUnknown := LookupAttackMetadata("T9999.999")
	if nameUnknown != "" || tacticUnknown != UnmappedAttackTactic {
		t.Fatalf("expected unmapped fallback for T9999.999, got name=%q tactic=%q", nameUnknown, tacticUnknown)
	}
}

func TestBuildPulseAttackDetails_DeduplicationAndURLs(t *testing.T) {
	details := BuildPulseAttackDetails([]string{" t1059.001 ", "T1059.001", "T9999", "not-an-attack-id", ""})
	if len(details) != 3 {
		t.Fatalf("expected 3 deduplicated items, got %+v", details)
	}

	if details[0].AttackID != "T1059.001" || !details[0].Mapped || details[0].MITREURL != "https://attack.mitre.org/techniques/T1059/001/" {
		t.Fatalf("unexpected subtechnique detail: %+v", details[0])
	}
	if details[1].AttackID != "T9999" || details[1].Mapped || details[1].Tactic != UnmappedAttackTactic || details[1].MITREURL != "https://attack.mitre.org/techniques/T9999/" {
		t.Fatalf("unexpected unmapped T9999 detail: %+v", details[1])
	}
	if details[2].AttackID != "NOT-AN-ATTACK-ID" || details[2].Mapped || details[2].MITREURL != "" {
		t.Fatalf("invalid ATT&CK string must have empty MITREURL and Mapped=false: %+v", details[2])
	}
}
