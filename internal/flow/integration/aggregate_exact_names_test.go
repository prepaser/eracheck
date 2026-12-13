package integration

import (
	"path/filepath"
	"testing"
)

func TestAggregateExactNamesStayDistinctThroughAnalyze(t *testing.T) {
	tests := []struct {
		name, operation string
	}{
		{name: "sum", operation: "SUMARRAY"},
		{name: "max", operation: "MAXARRAY"},
		{name: "min", operation: "MINARRAY"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o644)
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM foo,2\n#DIM FOO,2\n#DIM USER_N\n"), 0o644)
			source := "@MAIN\nfoo:0 = 1\nfoo:1 = 1\nFOO:0 = 0\nFOO:1 = 0\nUSER_N = 1 / " + test.operation + "(foo, 0, 2)\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			if hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("%s read FOO facts through foo: %#v", test.operation, result.Diagnostics)
			}
			source = "@MAIN\nfoo:0 = 0\nfoo:1 = 0\nFOO:0 = 1\nFOO:1 = 1\nUSER_N = 1 / " + test.operation + "(foo, 0, 2)\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err = Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("%s lost certified exact-name zero divisor: %#v", test.operation, result.Diagnostics)
			}
		})
	}
}

func TestAggregateExactNamesKeepIndexSourceDistinctThroughAnalyze(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o644)
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM foo,2\n#DIM FOO,4\n#DIM USER_N\n"), 0o644)
	source := "@MAIN\nfoo:0 = 0\nfoo:1 = 0\nFOO:0 = 2\nFOO:1 = 2\nUSER_N = foo:SUMARRAY(foo, 0, 2)\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA138", 6) {
		t.Fatalf("SUMARRAY(foo) used FOO's sum as an index: %#v", result.Diagnostics)
	}
	control := "@MAIN\nfoo:0 = 2\nfoo:1 = 2\nFOO:0 = 0\nFOO:1 = 0\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(control+"USER_N = 1 / (SUMARRAY(foo, 0, 2) - 4)\n"), 0o644)
	result, err = Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("sum used the wrong case-sensitive source: %#v", result.Diagnostics)
	}
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(control+"USER_N = foo:4\n"), 0o644)
	result, err = Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA138", 6) {
		t.Fatalf("out-of-range index was not diagnosed: %#v", result.Diagnostics)
	}
}

func TestCharacterAggregateExactNamesStayDistinctThroughAnalyze(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o644)
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM CHARADATA foo,2\n#DIM CHARADATA FOO,2\n#DIM USER_N\n"), 0o644)
	source := "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nfoo:0:1 = 1\nfoo:1:1 = 1\nFOO:0:1 = 0\nFOO:1:1 = 0\nUSER_N = 1 / SUMCARRAY(foo:0:1, 0, 2)\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 9) {
		t.Fatalf("SUMCARRAY(foo) read FOO character facts: %#v", result.Diagnostics)
	}
	source = "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nfoo:0:1 = 0\nfoo:1:1 = 0\nFOO:0:1 = 1\nFOO:1:1 = 1\nUSER_N = 1 / SUMCARRAY(foo:0:1, 0, 2)\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err = Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 9) {
		t.Fatalf("SUMCARRAY(foo) lost the exact-name zero divisor: %#v", result.Diagnostics)
	}
}
