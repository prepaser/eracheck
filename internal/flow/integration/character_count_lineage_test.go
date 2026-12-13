package integration

import (
	"path/filepath"
	"testing"
)

func TestCharacterCountLineageAcceptsCatalogBackedAdds(t *testing.T) {
	dir := t.TempDir()
	mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
	mustWriteFile(t, filepath.Join(dir, "CSV", "Chara.csv"), []byte("NO,1\nCFLAG,0,0\n"), 0o644)
	source := "@MAIN\nDELALLCHARA\nADDCHARA 1\nIF CHARANUM != 1\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := era200Lines(result)[4]; !got {
		t.Fatalf("catalog-backed character addition did not preserve CHARANUM: %#v", result.Diagnostics)
	}
}

func TestCharacterCountLineageCertifiesExactTransitions(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
	}{
		{"clear", "DELALLCHARA\nIF CHARANUM != 0", 3},
		{"void add", "DELALLCHARA\nADDVOIDCHARA\nIF CHARANUM != 1", 4},
		{"sequential copy", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA 0,1\nIF CHARANUM != 3", 5},
		{"distinct delete", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA 0,1\nDELCHARA 0,2\nIF CHARANUM != 1", 6},
		{"copy preserves", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA 0\nCOPYCHARA 0,1\nIF CHARANUM != 2", 6},
		{"swap preserves", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA 0\nSWAPCHARA 0,1\nIF CHARANUM != 2", 6},
		{"pickup deduplicates", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA 0,1\nPICKUPCHARA 2,2,0\nIF CHARANUM != 2", 6},
	} {
		t.Run(test.name, func(t *testing.T) { assertCharacterCountLineage(t, "MAIN", test.source, test.line, true, 0) })
	}
}

func TestCharacterCountLineageRejectsAmbiguousTransitions(t *testing.T) {
	for _, test := range []struct {
		name, source, function string
		line, errorLine        int
	}{
		{"default addition", "DELALLCHARA\nADDDEFCHARA\nIF CHARANUM == 1", "SYSTEM_TITLE", 4, 0},
		{"dynamic copy", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA FLAG:0\nIF CHARANUM == 2", "MAIN", 5, 0},
		{"duplicate delete", "DELALLCHARA\nADDVOIDCHARA\nADDCOPYCHARA 0\nDELCHARA 0,0\nIF CHARANUM == 0", "MAIN", 6, 5},
		{"special pickup", "DELALLCHARA\nADDVOIDCHARA\nPICKUPCHARA TARGET\nIF CHARANUM == 1", "MAIN", 5, 0},
		{"empty pickup", "DELALLCHARA\nADDVOIDCHARA\nPICKUPCHARA\nIF CHARANUM == 0", "MAIN", 5, 4},
		{"prior branch join", "DELALLCHARA\nIF CHARANUM != 0\nENDIF\nADDVOIDCHARA\nIF CHARANUM != 1", "MAIN", 6, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertCharacterCountLineage(t, test.function, test.source, test.line, false, test.errorLine)
		})
	}
}

func assertCharacterCountLineage(t *testing.T, function, body string, line int, want bool, errorLine int) {
	t.Helper()
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@"+function+"\n"+body+"\nENDIF\n"), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if errorLine != 0 {
		assertNoUnexpectedErrors(t, result, "ERA156")
		if !hasDiagnostic(result, "ERA156", errorLine) {
			t.Fatalf("missing expected ERA156 on line %d: %+v", errorLine, result.Diagnostics)
		}
	} else {
		assertNoUnexpectedErrors(t, result)
	}
	if got := era200Lines(result)[line]; got != want {
		t.Fatalf("ERA200 at line %d = %v, want %v: %#v", line, got, want, result.Diagnostics)
	}
}
