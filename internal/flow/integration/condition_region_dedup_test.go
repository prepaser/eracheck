package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestConstantConditionDedupRequiresReportedRegion(t *testing.T) {
	for index, source := range []string{
		"@MAIN\n#DIM VALUE\nVALUE = 0\nIF VALUE\nIF VALUE\nPRINTL dead\nENDIF\nENDIF\nIF VALUE\nENDIF\n",
		"@MAIN\n#DIM VALUE\nVALUE = 0\nGOTO LIVE\nIF VALUE\nPRINTL dead\nENDIF\n$LIVE\nIF VALUE\nENDIF\n",
	} {
		result, audit := analyzeAllAudits(t, source)
		regions := assertNoConditionsInsideReportedRegions(t, audit.ERA200)
		if index == 1 && regions == 0 {
			t.Fatalf("no independently reported region: %+v", result.Diagnostics)
		}
		if index == 0 && era200Lines(result)[5] {
			t.Fatalf("unreachable nested condition was reported: %+v", result.Diagnostics)
		}
		last := len(strings.Split(strings.TrimSpace(source), "\n")) - 1
		if !era200Lines(result)[last] {
			t.Fatalf("condition outside region was lost: %+v", result.Diagnostics)
		}
	}
}

func assertNoConditionsInsideReportedRegions(t *testing.T, records []analyzer.ERA200AuditRecord) int {
	t.Helper()
	regions := 0
	for _, record := range records {
		if record.Variant != "unreachable-region" {
			continue
		}
		regions++
		for _, other := range records {
			if other.Variant == "condition" && other.Line >= record.RegionFirstLine && other.Line <= record.RegionLastLine {
				t.Fatalf("condition duplicated by region: %+v / %+v", record, other)
			}
		}
	}
	return regions
}
