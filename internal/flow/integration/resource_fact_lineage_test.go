package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestResourceFactLineageCertifiesLiteralTransitions(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
	}{
		{"map release", "MAP_RELEASE \"missing\"\nIF MAP_EXIST(\"missing\")", 3},
		{"map create", "N = MAP_CREATE(\"created\")\nIF MAP_EXIST(\"created\") != 1", 3},
		{"unrelated family", "MAP_RELEASE \"missing\"\nDT_RELEASE \"other\"\nIF MAP_EXIST(\"missing\")", 4},
		{"xml release", "XML_RELEASE 1\nIF XML_EXIST(1)", 3},
		{"datatable release", "DT_RELEASE \"missing\"\nIF DT_EXIST(\"missing\")", 3},
		{"graphics release", "GDISPOSE 7\nIF GCREATED(7)", 3},
		{"sprite release", "SPRITEDISPOSE \"Asset\"\nIF SPRITECREATED(\"asset\")", 3},
	} {
		t.Run(test.name, func(t *testing.T) { assertResourceFactLineage(t, test.source, test.line, true) })
	}
}

func TestResourceFactLineageRejectsUncertainTransitions(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
	}{
		{"dynamic key", "MAP_RELEASE NAME\nIF MAP_EXIST(NAME)", 3},
		{"unknown call", "MAP_RELEASE \"missing\"\nCALL UNKNOWN\nIF MAP_EXIST(\"missing\")", 4},
		{"conditional sprite create", "SPRITECREATE \"Asset\", 0\nIF SPRITECREATED(\"asset\")", 3},
	} {
		t.Run(test.name, func(t *testing.T) { assertResourceFactLineage(t, test.source, test.line, false) })
	}
}

func TestResourceFactLineageCertifiesEqualBranchLifecycle(t *testing.T) {
	assertResourceFactLineage(t, "IF FLAG\nMAP_CREATE \"items\"\nELSE\nMAP_CREATE \"items\"\nENDIF\nIF MAP_EXIST(\"items\")", 7, true)
}

func TestResourceFactLineageSilencesUnequalBranchLifecycle(t *testing.T) {
	for _, body := range []string{
		"IF FLAG\nMAP_CREATE \"items\"\nELSE\nMAP_RELEASE \"items\"\nENDIF\nIF MAP_EXIST(\"items\")",
		"IF FLAG\nMAP_CREATE \"items\"\nELSE\nENDIF\nIF MAP_EXIST(\"items\")",
	} {
		assertResourceFactLineage(t, body, 7, false)
	}
}

func TestResourceFactLineageUsesExactExistenceBranch(t *testing.T) {
	assertResourceFactLineage(t, "MAP_CREATE \"items\"\nIF MAP_EXIST(\"items\")\nMAP_CREATE \"items\"\nELSE\nMAP_CREATE \"items\"\nENDIF\nIF MAP_EXIST(\"items\")", 8, true)
}

func assertResourceFactLineage(t *testing.T, body string, line int, want bool) {
	t.Helper()
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n"+body+"\nENDIF\n"), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if got := era200Lines(result)[line]; got != want {
		t.Fatalf("ERA200 at line %d = %v, want %v: %#v", line, got, want, result.Diagnostics)
	}
}
