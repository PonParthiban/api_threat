package services

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	TimestampFieldModified  = "modified"
	TimestampFieldCollected = "collected_at"
	TimestampFieldReported  = "reported"
)

var istLocation = loadISTLocation()

func loadISTLocation() *time.Location {
	if loc, err := time.LoadLocation("Asia/Kolkata"); err == nil {
		return loc
	}
	return time.FixedZone("IST", 5*3600+30*60)
}

// ParsedAskQuery captures deterministic date, recency, timestamp-kind, severity, scope,
// and ambiguity signals extracted from a natural-language ThreatScope question.
type ParsedAskQuery struct {
	CleanedQuery     string
	ModifiedFrom     string
	ModifiedTo       string
	Days             int
	HasExplicitDays  bool
	SortBy           string // "" or "recent"
	TimestampField   string // "modified", "collected_at", or "reported"
	HasSeverityScope bool
	HasFilterScope   bool
	IsAmbiguous      bool
	HasExactEntity   bool
	DateWindowLabel  string
}

var (
	explicitDateRangeRe = regexp.MustCompile(`(?i)\b(?:between|from)\s+(\d{4}-\d{2}-\d{2})\s+(?:and|to|until|through|-)\s+(\d{4}-\d{2}-\d{2})\b|\b(\d{4}-\d{2}-\d{2})\s*(?:\.\.|to|-)\s*(\d{4}-\d{2}-\d{2})\b`)
	singleDateSinceRe   = regexp.MustCompile(`(?i)\b(?:since|after)\s+(\d{4}-\d{2}-\d{2})\b`)
	todayCueRe          = regexp.MustCompile(`(?i)\btoday\b`)
	yesterdayCueRe      = regexp.MustCompile(`(?i)\byesterday\b`)
	recentSortCueRe     = regexp.MustCompile(`(?i)\b(?:latest|most\s+recent(?:ly)?|recently\s+(?:modified|updated|added|collected|reported)|newest|fresh(?:est)?)\b`)
	collectedFieldCueRe = regexp.MustCompile(`(?i)\b(?:collected|ingested|synced|retrieved|fetched)\b`)
	modifiedFieldCueRe  = regexp.MustCompile(`(?i)\b(?:modified|updated)\b`)
	reportedFieldCueRe  = regexp.MustCompile(`(?i)\b(?:reported|published|created)\b`)
	severityCueRe       = regexp.MustCompile(`(?i)\b(?:critical|high[\s-]severity|medium[\s-]severity|low[\s-]severity|severity|cvss)\b`)
	countryPhraseCueRe  = regexp.MustCompile(`(?i)\b(?:in|targeting|against|affecting|from)\s+(?:the\s+)?(?:india|united\s+states|usa|us|uk|united\s+kingdom|germany|france|china|russia|japan|italy|spain|brazil|canada|australia|israel|ukraine|iran|korea|singapore|indonesia|uae|romania)\b`)
	industryPhraseCueRe = regexp.MustCompile(`(?i)\b(?:finance|financial|banking|healthcare|health|government|gov|energy|retail|telecom(?:munications)?|tech(?:nology)?|education|manufacturing|transportation|media|hospitality|defense|aviation|critical\s+infrastructure)\b`)
	ambiguousPhraseRe   = regexp.MustCompile(`(?i)^\s*(?:tell\s+me\s+(?:about|more\s+about)|explain|describe|summarize|show(?:\s+me)?|what\s+is|what\s+about|details?\s+(?:on|about|for))\s+(?:the\s+|this\s+|that\s+|an?\s+|some\s+)?(?:attack|threat|incident|pulse|malware|campaign|alert|issue|event|it|this|that)\s*[?.!]*\s*$`)
	isoDateTokenRe      = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)
	dateFillerPhraseRe  = regexp.MustCompile(`(?i)\b(?:between|from|since|after|before|and|to|until|through|today|yesterday|last|past|over|latest|most\s+recent(?:ly)?|recently|newest|modified|updated|reported|collected|pulses?|threats?|reports?|show(?:\s+me)?|the|in|for|of|me|are|were|is|was|what|which|find)\b`)
)

// ParseAskQuery deterministically parses IST-aware relative/explicit date bounds, recency sorting,
// timestamp provenance, unsupported severity filters, and obvious ambiguity before any LLM call.
func ParseAskQuery(question string, nowUTC time.Time) ParsedAskQuery {
	q := strings.TrimSpace(question)
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	} else {
		nowUTC = nowUTC.UTC()
	}

	out := ParsedAskQuery{
		CleanedQuery:   q,
		Days:           -1,
		TimestampField: TimestampFieldModified,
	}
	if q == "" {
		out.IsAmbiguous = true
		return out
	}

	out.HasExactEntity = mixedCVERe.MatchString(q) || mixedIPv4Re.MatchString(q) || mixedHashRe.MatchString(q) || mixedAttackIDRe.MatchString(q)

	switch {
	case collectedFieldCueRe.MatchString(q):
		out.TimestampField = TimestampFieldCollected
	case modifiedFieldCueRe.MatchString(q):
		out.TimestampField = TimestampFieldModified
	case reportedFieldCueRe.MatchString(q):
		out.TimestampField = TimestampFieldReported
	}

	out.HasSeverityScope = severityCueRe.MatchString(q)
	out.HasFilterScope = countryPhraseCueRe.MatchString(q) || industryPhraseCueRe.MatchString(q)

	if recentSortCueRe.MatchString(q) {
		out.SortBy = "recent"
	}

	nowIST := nowUTC.In(istLocation)
	todayStartIST := time.Date(nowIST.Year(), nowIST.Month(), nowIST.Day(), 0, 0, 0, 0, istLocation)

	// 1. Explicit YYYY-MM-DD range.
	if m := explicitDateRangeRe.FindStringSubmatch(q); len(m) == 5 {
		rawFrom, rawTo := m[1], m[2]
		if rawFrom == "" {
			rawFrom, rawTo = m[3], m[4]
		}
		if tFrom, err1 := time.Parse("2006-01-02", rawFrom); err1 == nil {
			if tTo, err2 := time.Parse("2006-01-02", rawTo); err2 == nil && !tFrom.After(tTo) {
				out.ModifiedFrom = rawFrom
				out.ModifiedTo = rawTo
				out.SortBy = "recent"
				out.DateWindowLabel = rawFrom + " to " + rawTo
				out.CleanedQuery = stripDateRangeTokens(q)
				span := int(tTo.Sub(tFrom).Hours()/24) + 1
				if span > 0 && span <= MaxAnalyticsDays {
					out.Days = span
					out.HasExplicitDays = true
				}
			}
		}
	} else if m := singleDateSinceRe.FindStringSubmatch(q); len(m) == 2 {
		if tFrom, err := time.Parse("2006-01-02", m[1]); err == nil {
			todayUTC := nowIST.UTC().Format("2006-01-02")
			if !tFrom.After(nowIST.UTC()) {
				out.ModifiedFrom = m[1]
				out.ModifiedTo = todayUTC
				out.SortBy = "recent"
				out.DateWindowLabel = "since " + m[1]
				out.CleanedQuery = stripDateRangeTokens(q)
			}
		}
	} else if todayCueRe.MatchString(q) {
		startUTC := todayStartIST.UTC()
		endUTC := todayStartIST.Add(24*time.Hour - time.Second).UTC()
		out.ModifiedFrom = startUTC.Format(time.RFC3339)
		out.ModifiedTo = endUTC.Format(time.RFC3339)
		out.Days = 1
		out.HasExplicitDays = true
		out.SortBy = "recent"
		out.DateWindowLabel = todayStartIST.Format("2006-01-02") + " (IST)"
		out.CleanedQuery = strings.TrimSpace(todayCueRe.ReplaceAllString(q, " "))
	} else if yesterdayCueRe.MatchString(q) {
		yStartIST := todayStartIST.Add(-24 * time.Hour)
		yEndIST := todayStartIST.Add(-time.Second)
		out.ModifiedFrom = yStartIST.UTC().Format(time.RFC3339)
		out.ModifiedTo = yEndIST.UTC().Format(time.RFC3339)
		out.Days = 1
		out.HasExplicitDays = true
		out.SortBy = "recent"
		out.DateWindowLabel = yStartIST.Format("2006-01-02") + " (IST)"
		out.CleanedQuery = strings.TrimSpace(yesterdayCueRe.ReplaceAllString(q, " "))
	} else if m := trailingDaysRe.FindStringSubmatch(q); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			if n > MaxAnalyticsDays {
				n = MaxAnalyticsDays
			}
			out.Days = n
			out.HasExplicitDays = true
			startIST := todayStartIST.Add(-time.Duration(n-1) * 24 * time.Hour)
			out.ModifiedFrom = startIST.UTC().Format(time.RFC3339)
			out.ModifiedTo = todayStartIST.Add(24*time.Hour - time.Second).UTC().Format(time.RFC3339)
			out.SortBy = "recent"
			out.DateWindowLabel = "last " + strconv.Itoa(n) + " days (IST)"
		}
	}

	// If a recency-only query has no meaningful topic words left, clear the query string so Rust
	// returns strictly the newest pulses ordered by modified DESC rather than BM25 matching "modified".
	if out.SortBy == "recent" && !out.HasExactEntity {
		residual := strings.TrimSpace(dateFillerPhraseRe.ReplaceAllString(strings.ToLower(isoDateTokenRe.ReplaceAllString(out.CleanedQuery, " ")), " "))
		residual = strings.Trim(residual, ".,?!;:- ")
		if residual == "" {
			out.CleanedQuery = ""
		}
	}

	// Obvious ambiguous request with no named threat/entity/date/filter.
	if !out.HasExactEntity && out.ModifiedFrom == "" && out.SortBy == "" && ambiguousPhraseRe.MatchString(q) {
		out.IsAmbiguous = true
	}

	return out
}

func stripDateRangeTokens(q string) string {
	s := explicitDateRangeRe.ReplaceAllString(q, " ")
	s = singleDateSinceRe.ReplaceAllString(s, " ")
	s = isoDateTokenRe.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(s), " ")
}
