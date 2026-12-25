package integration

import (
	"slices"
	"testing"
)

func TestAnalyzeTracksLiteralReplace(t *testing.T) {
	for _, test := range []struct {
		name, assignment string
		want             []int
	}{
		{"literal", `VALUE '= REPLACE("abcabc", "ab", "X")`, []int{4}},
		{"regex-metacharacter", `VALUE '= REPLACE("abc", "[", "X")`, nil},
		{"unknown-source", `VALUE '= REPLACE(ARGS, "ab", "X")`, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIMS VALUE\n" + test.assignment + "\nIF VALUE == \"XcXc\"\nPRINTL live replace\nENDIF\n"
			result := analyzeMain(t, []byte(source), 0o644, Options{})
			lines := diagnosticLines(result.Diagnostics, "ERA200")
			if !slices.Equal(lines, test.want) {
				t.Fatalf("ERA200 lines = %v, diagnostics = %#v", lines, result.Diagnostics)
			}
		})
	}
}

func TestAnalyzeCurrentAlignmentRequiresTrustedLineage(t *testing.T) {
	tests := []struct {
		name, source string
		want         []int
	}{
		{"direct", "@MAIN\nALIGNMENT LEFT\nIF CURRENTALIGN() == \"LEFT\"\nPRINTL live\nENDIF\n", []int{3}},
		{"unknown-call", "@MAIN\nALIGNMENT LEFT\nCALL USERMETHOD\nIF CURRENTALIGN() == \"LEFT\"\nPRINTL maybe\nENDIF\n", nil},
		{"conflicting-join", "@MAIN\nIF FLAG\nALIGNMENT LEFT\nELSE\nALIGNMENT RIGHT\nENDIF\nIF CURRENTALIGN() == \"LEFT\"\nPRINTL maybe\nENDIF\n", nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeMain(t, []byte(test.source), 0o644, Options{})
			lines := diagnosticLines(result.Diagnostics, "ERA200")
			if !slices.Equal(lines, test.want) {
				t.Fatalf("ERA200 lines = %v, diagnostics = %#v", lines, result.Diagnostics)
			}
		})
	}
}
