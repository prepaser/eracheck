package main

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestReplaceGeneratedRuleSection(t *testing.T) {
	input := "before\n<!-- BEGIN GENERATED ERROR RULES -->\nold\n<!-- END GENERATED ERROR RULES -->\nafter"
	got := replace(input, analyzer.Error)
	if strings.Contains(got, "\nold\n") || !strings.Contains(got, analyzer.RuleTableMarkdown(analyzer.Error)) {
		t.Fatalf("generated section = %q", got)
	}
}

func TestReplaceRejectsMissingMarkers(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing marker did not panic")
		}
	}()
	replace("", analyzer.Warn)
}
