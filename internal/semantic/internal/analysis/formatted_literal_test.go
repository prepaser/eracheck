package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func TestSemanticStringLiteralFormattedBoundaries(t *testing.T) {
	tests := []struct {
		name, source, value string
		known               bool
	}{
		{name: "ordinary", source: `"plain"`, value: "plain", known: true},
		{name: "formatted constant", source: `@"plain"`, value: "plain", known: true},
		{name: "parenthesized formatted constant", source: `(@"plain")`, value: "plain", known: true},
		{name: "escaped markers", source: `@"\% \{"`, value: "% {", known: true},
		{name: "percent interpolation", source: `@"%SUBSTRING("[abc",1)%"`, known: false},
		{name: "parenthesized percent interpolation", source: `(@"%SUBSTRING("[abc",1)%")`, known: false},
		{name: "brace interpolation", source: `@"{VALUE}"`, known: false},
		{name: "conditional interpolation", source: `@"\@1?yes#no\@"`, known: false},
		{name: "triple symbol", source: `@"***"`, known: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, known := expr.StringLiteral(test.source)
			if known != test.known || known && value != test.value {
				t.Fatalf("expr.StringLiteral(%q) = (%q, %v), want (%q, %v)", test.source, value, known, test.value, test.known)
			}
		})
	}
}

func TestFormattedInterpolationIsNotAConstantMethodOrName(t *testing.T) {
	regex := analyzeOrdinaryCommandSource(t, `@MAIN
#DIM USER_RESULT
USER_RESULT = REGEXPMATCH("abc", (@"%SUBSTRING("[abc",1)%"))
`, model.Config{Engine: "emuera-em"})
	for _, candidate := range regex.Candidates {
		if candidate.Code == "ERA178" {
			t.Fatalf("formatted regex was validated as a literal: %#v", regex.Candidates)
		}
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIMS USER_SRC, 2\n#DIMS USER_DST, 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(`@MAIN
ARRAYCOPY (@"%SUBSTRING("xUSER_SRC",1)%"), "USER_DST"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	arrayCopy := Analyze(loaded.Project, model.Config{Engine: "emuera-em", World: "closed"})
	for _, candidate := range arrayCopy.Candidates {
		if candidate.Code == "ERA156" {
			t.Fatalf("formatted array name was checked as a literal: %#v", arrayCopy.Candidates)
		}
	}
}

func TestConstantStringFallbackDoesNotPromoteFormattedInterpolation(t *testing.T) {
	analyzer := &projectAnalyzer{}
	if value, known := analyzer.constantStringExpressionForFunction("", `"prefix" + (@"%SUBSTRING("x",1)%")`); known {
		t.Fatalf("formatted interpolation became a constant %q", value)
	}
}
