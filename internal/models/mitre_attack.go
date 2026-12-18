package models

import (
	"regexp"
	"strings"
)

var validMITREAttackIDRegex = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// AttackTechniqueDetail enriches a stored ATT&CK ID with canonical metadata and official URL when valid.
type AttackTechniqueDetail struct {
	AttackID string `json:"attack_id"`
	BaseID   string `json:"base_id"`
	Name     string `json:"name"`
	Tactic   string `json:"tactic"`
	Mapped   bool   `json:"mapped"`
	MITREURL string `json:"mitre_url,omitempty"`
}

// AttackTaxonomyEntry maps a canonical MITRE ATT&CK Enterprise base technique ID to its name and primary tactic.
type AttackTaxonomyEntry struct {
	ID     string
	Name   string
	Tactic string
}

const UnmappedAttackTactic = "Other / Unmapped"

// CanonicalAttackTaxonomy provides deterministic primary MITRE ATT&CK Enterprise tactic classifications
// for base technique IDs (sub-techniques like T1059.001 resolve cleanly to parent T1059 when unmapped directly).
var CanonicalAttackTaxonomy = []AttackTaxonomyEntry{
	// Reconnaissance
	{ID: "T1595", Name: "Active Scanning", Tactic: "Reconnaissance"},
	{ID: "T1592", Name: "Gather Victim Host Information", Tactic: "Reconnaissance"},
	{ID: "T1589", Name: "Gather Victim Identity Information", Tactic: "Reconnaissance"},
	{ID: "T1590", Name: "Gather Victim Network Information", Tactic: "Reconnaissance"},
	{ID: "T1591", Name: "Gather Victim Org Information", Tactic: "Reconnaissance"},
	{ID: "T1598", Name: "Phishing for Information", Tactic: "Reconnaissance"},

	// Resource Development
	{ID: "T1583", Name: "Acquire Infrastructure", Tactic: "Resource Development"},
	{ID: "T1584", Name: "Compromise Infrastructure", Tactic: "Resource Development"},
	{ID: "T1586", Name: "Compromise Accounts", Tactic: "Resource Development"},
	{ID: "T1587", Name: "Develop Capabilities", Tactic: "Resource Development"},
	{ID: "T1588", Name: "Obtain Capabilities", Tactic: "Resource Development"},
	{ID: "T1608", Name: "Stage Capabilities", Tactic: "Resource Development"},

	// Initial Access
	{ID: "T1189", Name: "Drive-by Compromise", Tactic: "Initial Access"},
	{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "Initial Access"},
	{ID: "T1133", Name: "External Remote Services", Tactic: "Initial Access"},
	{ID: "T1200", Name: "Hardware Additions", Tactic: "Initial Access"},
	{ID: "T1566", Name: "Phishing", Tactic: "Initial Access"},
	{ID: "T1091", Name: "Replication Through Removable Media", Tactic: "Initial Access"},
	{ID: "T1195", Name: "Supply Chain Compromise", Tactic: "Initial Access"},
	{ID: "T1199", Name: "Trusted Relationship", Tactic: "Initial Access"},
	{ID: "T1078", Name: "Valid Accounts", Tactic: "Initial Access"},

	// Execution
	{ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution"},
	{ID: "T1203", Name: "Exploitation for Client Execution", Tactic: "Execution"},
	{ID: "T1559", Name: "Inter-Process Communication", Tactic: "Execution"},
	{ID: "T1106", Name: "Native API", Tactic: "Execution"},
	{ID: "T1053", Name: "Scheduled Task/Job", Tactic: "Execution"},
	{ID: "T1129", Name: "Shared Modules", Tactic: "Execution"},
	{ID: "T1569", Name: "System Services", Tactic: "Execution"},
	{ID: "T1204", Name: "User Execution", Tactic: "Execution"},
	{ID: "T1047", Name: "Windows Management Instrumentation", Tactic: "Execution"},

	// Persistence
	{ID: "T1098", Name: "Account Manipulation", Tactic: "Persistence"},
	{ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: "Persistence"},
	{ID: "T1136", Name: "Create Account", Tactic: "Persistence"},
	{ID: "T1543", Name: "Create or Modify System Process", Tactic: "Persistence"},
	{ID: "T1546", Name: "Event Triggered Execution", Tactic: "Persistence"},
	{ID: "T1574", Name: "Hijack Execution Flow", Tactic: "Persistence"},
	{ID: "T1505", Name: "Server Software Component", Tactic: "Persistence"},
	{ID: "T1037", Name: "Boot or Logon Initialization Scripts", Tactic: "Persistence"},

	// Privilege Escalation
	{ID: "T1548", Name: "Abuse Elevation Control Mechanism", Tactic: "Privilege Escalation"},
	{ID: "T1134", Name: "Access Token Manipulation", Tactic: "Privilege Escalation"},
	{ID: "T1068", Name: "Exploitation for Privilege Escalation", Tactic: "Privilege Escalation"},

	// Defense Evasion
	{ID: "T1140", Name: "Deobfuscate/Decode Files or Information", Tactic: "Defense Evasion"},
	{ID: "T1480", Name: "Execution Guardrails", Tactic: "Defense Evasion"},
	{ID: "T1564", Name: "Hide Artifacts", Tactic: "Defense Evasion"},
	{ID: "T1562", Name: "Impair Defenses", Tactic: "Defense Evasion"},
	{ID: "T1070", Name: "Indicator Removal", Tactic: "Defense Evasion"},
	{ID: "T1036", Name: "Masquerading", Tactic: "Defense Evasion"},
	{ID: "T1112", Name: "Modify Registry", Tactic: "Defense Evasion"},
	{ID: "T1027", Name: "Obfuscated Files or Information", Tactic: "Defense Evasion"},
	{ID: "T1055", Name: "Process Injection", Tactic: "Defense Evasion"},
	{ID: "T1014", Name: "Rootkit", Tactic: "Defense Evasion"},
	{ID: "T1553", Name: "Subvert Trust Controls", Tactic: "Defense Evasion"},
	{ID: "T1218", Name: "System Binary Proxy Execution", Tactic: "Defense Evasion"},
	{ID: "T1497", Name: "Virtualization/Sandbox Evasion", Tactic: "Defense Evasion"},
	{ID: "T1202", Name: "Indirect Command Execution", Tactic: "Defense Evasion"},
	{ID: "T1620", Name: "Reflective Code Loading", Tactic: "Defense Evasion"},

	// Credential Access
	{ID: "T1110", Name: "Brute Force", Tactic: "Credential Access"},
	{ID: "T1555", Name: "Credentials from Password Stores", Tactic: "Credential Access"},
	{ID: "T1212", Name: "Exploitation for Credential Access", Tactic: "Credential Access"},
	{ID: "T1187", Name: "Forced Authentication", Tactic: "Credential Access"},
	{ID: "T1056", Name: "Input Capture", Tactic: "Credential Access"},
	{ID: "T1040", Name: "Network Sniffing", Tactic: "Credential Access"},
	{ID: "T1003", Name: "OS Credential Dumping", Tactic: "Credential Access"},
	{ID: "T1558", Name: "Steal or Forge Kerberos Tickets", Tactic: "Credential Access"},
	{ID: "T1539", Name: "Steal Web Session Cookie", Tactic: "Credential Access"},
	{ID: "T1552", Name: "Unsecured Credentials", Tactic: "Credential Access"},

	// Discovery
	{ID: "T1087", Name: "Account Discovery", Tactic: "Discovery"},
	{ID: "T1083", Name: "File and Directory Discovery", Tactic: "Discovery"},
	{ID: "T1046", Name: "Network Service Discovery", Tactic: "Discovery"},
	{ID: "T1135", Name: "Network Share Discovery", Tactic: "Discovery"},
	{ID: "T1069", Name: "Permission Groups Discovery", Tactic: "Discovery"},
	{ID: "T1057", Name: "Process Discovery", Tactic: "Discovery"},
	{ID: "T1012", Name: "Query Registry", Tactic: "Discovery"},
	{ID: "T1018", Name: "Remote System Discovery", Tactic: "Discovery"},
	{ID: "T1518", Name: "Software Discovery", Tactic: "Discovery"},
	{ID: "T1082", Name: "System Information Discovery", Tactic: "Discovery"},
	{ID: "T1016", Name: "System Network Configuration Discovery", Tactic: "Discovery"},
	{ID: "T1049", Name: "System Network Connections Discovery", Tactic: "Discovery"},
	{ID: "T1033", Name: "System Owner/User Discovery", Tactic: "Discovery"},
	{ID: "T1124", Name: "System Time Discovery", Tactic: "Discovery"},

	// Lateral Movement
	{ID: "T1210", Name: "Exploitation of Remote Services", Tactic: "Lateral Movement"},
	{ID: "T1570", Name: "Lateral Tool Transfer", Tactic: "Lateral Movement"},
	{ID: "T1021", Name: "Remote Services", Tactic: "Lateral Movement"},
	{ID: "T1550", Name: "Use Alternate Authentication Material", Tactic: "Lateral Movement"},

	// Collection
	{ID: "T1560", Name: "Archive Collected Data", Tactic: "Collection"},
	{ID: "T1119", Name: "Automated Collection", Tactic: "Collection"},
	{ID: "T1115", Name: "Clipboard Data", Tactic: "Collection"},
	{ID: "T1005", Name: "Data from Local System", Tactic: "Collection"},
	{ID: "T1074", Name: "Data Staged", Tactic: "Collection"},
	{ID: "T1113", Name: "Screen Capture", Tactic: "Collection"},
	{ID: "T1114", Name: "Email Collection", Tactic: "Collection"},

	// Command and Control
	{ID: "T1071", Name: "Application Layer Protocol", Tactic: "Command and Control"},
	{ID: "T1132", Name: "Data Encoding", Tactic: "Command and Control"},
	{ID: "T1008", Name: "Fallback Channels", Tactic: "Command and Control"},
	{ID: "T1105", Name: "Ingress Tool Transfer", Tactic: "Command and Control"},
	{ID: "T1573", Name: "Encrypted Channel", Tactic: "Command and Control"},
	{ID: "T1095", Name: "Non-Application Layer Protocol", Tactic: "Command and Control"},
	{ID: "T1571", Name: "Non-Standard Port", Tactic: "Command and Control"},
	{ID: "T1572", Name: "Protocol Tunneling", Tactic: "Command and Control"},
	{ID: "T1090", Name: "Proxy", Tactic: "Command and Control"},
	{ID: "T1219", Name: "Remote Access Software", Tactic: "Command and Control"},
	{ID: "T1102", Name: "Web Service", Tactic: "Command and Control"},

	// Exfiltration
	{ID: "T1020", Name: "Automated Exfiltration", Tactic: "Exfiltration"},
	{ID: "T1030", Name: "Data Transfer Size Limits", Tactic: "Exfiltration"},
	{ID: "T1048", Name: "Exfiltration Over Alternative Protocol", Tactic: "Exfiltration"},
	{ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "Exfiltration"},
	{ID: "T1567", Name: "Exfiltration Over Web Service", Tactic: "Exfiltration"},

	// Impact
	{ID: "T1485", Name: "Data Destruction", Tactic: "Impact"},
	{ID: "T1486", Name: "Data Encrypted for Impact", Tactic: "Impact"},
	{ID: "T1491", Name: "Defacement", Tactic: "Impact"},
	{ID: "T1499", Name: "Endpoint Denial of Service", Tactic: "Impact"},
	{ID: "T1490", Name: "Inhibit System Recovery", Tactic: "Impact"},
	{ID: "T1498", Name: "Network Denial of Service", Tactic: "Impact"},
	{ID: "T1489", Name: "Service Stop", Tactic: "Impact"},
	{ID: "T1529", Name: "System Shutdown/Reboot", Tactic: "Impact"},
}

var attackTaxonomyByID = buildAttackTaxonomyIndex()

func buildAttackTaxonomyIndex() map[string]AttackTaxonomyEntry {
	out := make(map[string]AttackTaxonomyEntry, len(CanonicalAttackTaxonomy))
	for _, entry := range CanonicalAttackTaxonomy {
		out[entry.ID] = entry
	}
	return out
}

// NormalizeAttackID normalizes an ATT&CK identifier string (trimmed uppercase).
func NormalizeAttackID(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}

// AttackBaseID extracts the parent ATT&CK technique ID (e.g. T1059.001 -> T1059).
func AttackBaseID(raw string) string {
	norm := NormalizeAttackID(raw)
	if dot := strings.IndexByte(norm, '.'); dot > 0 {
		return norm[:dot]
	}
	return norm
}

// OfficialMITRETechniqueURL returns the canonical attack.mitre.org URL only for well-formed ATT&CK IDs.
func OfficialMITRETechniqueURL(rawID string) string {
	norm := NormalizeAttackID(rawID)
	if !validMITREAttackIDRegex.MatchString(norm) {
		return ""
	}
	if dot := strings.IndexByte(norm, '.'); dot > 0 {
		return "https://attack.mitre.org/techniques/" + norm[:dot] + "/" + norm[dot+1:] + "/"
	}
	return "https://attack.mitre.org/techniques/" + norm + "/"
}

// BuildPulseAttackDetails normalizes, deduplicates, and enriches raw ATT&CK IDs without inventing metadata.
func BuildPulseAttackDetails(attackIDs []string) []AttackTechniqueDetail {
	if len(attackIDs) == 0 {
		return []AttackTechniqueDetail{}
	}
	out := make([]AttackTechniqueDetail, 0, len(attackIDs))
	seen := make(map[string]struct{}, len(attackIDs))
	for _, raw := range attackIDs {
		norm := NormalizeAttackID(raw)
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		name, tactic := LookupAttackMetadata(norm)
		out = append(out, AttackTechniqueDetail{
			AttackID: norm,
			BaseID:   AttackBaseID(norm),
			Name:     name,
			Tactic:   tactic,
			Mapped:   name != "",
			MITREURL: OfficialMITRETechniqueURL(norm),
		})
	}
	return out
}

// LookupAttackMetadata returns the canonical technique name (or empty string if unknown)
// and primary Enterprise tactic (or UnmappedAttackTactic when unknown).
func LookupAttackMetadata(rawID string) (string, string) {
	norm := NormalizeAttackID(rawID)
	if norm == "" {
		return "", UnmappedAttackTactic
	}
	if entry, ok := attackTaxonomyByID[norm]; ok {
		return entry.Name, entry.Tactic
	}
	base := AttackBaseID(norm)
	if entry, ok := attackTaxonomyByID[base]; ok {
		return entry.Name, entry.Tactic
	}
	return "", UnmappedAttackTactic
}
