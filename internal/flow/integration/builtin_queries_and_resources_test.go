package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestUserMethodOverrideDoesNotFallBackToResourceBuiltin(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAP_EXIST(ARGS:0)
#FUNCTION
PRINTL side
RETURNF STRLENS(ARGS:0)
@MAIN
MAP_CREATE "x"
MAP_RELEASE "x"
IF MAP_EXIST("x") != 0
PRINTL live
ENDIF
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if countDiagnostics(result.Diagnostics, "ERA200") != 0 {
		t.Fatalf("user override used builtin result: %+v", result.Diagnostics)
	}
}

func TestMacroQueryRespectsIdentifierCase(t *testing.T) {
	for _, test := range []struct {
		mode, query string
		dead        bool
	}{
		{"NO", "foo", false},
		{"NO", "FOO", true},
		{"YES", "foo", true},
	} {
		t.Run(test.mode+"/"+test.query, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Ignore case:"+test.mode+"\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "macros.erh"), []byte("#DEFINE FOO 1\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF ISDEFINED(\""+test.query+"\") == 0\nPRINTL body\nENDIF\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA200", 3); got != test.dead {
				t.Fatalf("dead body = %t, want %t: %+v", got, test.dead, result.Diagnostics)
			}
		})
	}
}

func TestLiteralBuiltinQueriesPreserveRuntimeSpelling(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "macros.erh"), []byte("#DEFINE FEATURE 1\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
IF ISDEFINED(" FEATURE ") != 1
PRINTL live
ENDIF
IF EXISTFUNCTION(" F ", 1) != 2
PRINTL live
ENDIF
RETURN
@F
#FUNCTION
RETURNF 0
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 3) || hasDiagnostic(result, "ERA200", 6) {
		t.Fatalf("literal lookup was normalized before runtime lookup: %+v", result.Diagnostics)
	}
}

func TestExistFunctionInvariantUpperLeavesDotlessI(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
IF EXISTFUNCTION("ı", 1) != 2
PRINTL live
ENDIF
RETURN
@I
#FUNCTION
RETURNF 0
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("dotless i matched ASCII I in invariant lookup: %+v", result.Diagnostics)
	}
}

func TestSignZeroPropagatesExactDivisor(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nLOCAL = SIGN(0)\nPRINTV 1 / LOCAL\nRETURN\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 3) {
		t.Fatalf("exact zero divisor was missed: %+v", result.Diagnostics)
	}
}

func TestResourceBoundsWithAuthenticatedVariableID(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
LOCALS '= "x"
MAP_CREATE "x"
IF MAP_EXIST(LOCALS) == 2
PRINTL impossible
ENDIF
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 4) && !hasDiagnostic(result, "ERA200", 5) {
		t.Fatalf("resource return bounds were not certified: %+v", result.Diagnostics)
	}
}

func TestCharacterSelectorIsNotAnArrayDimension(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "CSV"), 0o700)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("CDFLAG,100,100\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF CDFLAG:999:0:0 == 1\nPRINTL body\nENDIF\nRETURN\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if countDiagnostics(result.Diagnostics, "ERA137") != 0 {
		t.Fatalf("character selector was checked as an array dimension: %+v", result.Diagnostics)
	}
}

func TestExactLazyProviderIsDeclared(t *testing.T) {
	root := t.TempDir()
	mustMkdirAll(t, filepath.Join(root, "ERB", "lazy"), 0o700)
	for name, source := range map[string]string{
		"emuera.config":    "Ignore case:NO\nDo not ignore case for functions and attributes:YES\nSearch subfolders:YES\n",
		"lazyloading.cfg":  "lazy\n",
		"lazyloading.dat":  "foo\tlazy/foo.erb\n",
		"ERB/main.erb":     "@MAIN\nCALL foo\nRETURN\n",
		"ERB/lazy/foo.erb": "@foo\nRETURN\n",
	} {
		mustWriteFile(t, filepath.Join(root, name), []byte(source), 0o600)
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if countDiagnostics(result.Diagnostics, "ERA173") != 0 {
		t.Fatalf("exact lazy provider was lost: %+v", result.Diagnostics)
	}
}
