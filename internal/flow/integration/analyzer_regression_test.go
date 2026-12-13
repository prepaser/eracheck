package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestConstantExpressionEvaluation(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST ZERO = 0\nIF 1 + 2 * 3 == 7 && !ZERO\nELSE\nPRINTL dead\nENDIF\nSIF (ZERO ? 1 # 0)\nPRINTL skipped\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 0 || r.Infos != 2 || r.Diagnostics[0].Code != "ERA218" || r.Diagnostics[1].Code != "ERA218" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestProjectConfig(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "patch"), 0o755)

	mustWriteFile(t, filepath.Join(d, ".eracheckrc"), []byte("engine=emuera-em\nworld=closed\ndebug=true\nbuiltin=HOOK\nexclude=patch/**\ndefine=FEATURE\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("[IF_FEATURE]\n@MAIN\nCALL HOOK\n[ENDIF]\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "patch", "dup.erb"), []byte(testMainHeader), 0644)
	r, err := Analyze(d)
	if err != nil || r.Errors != 0 || r.Files != 1 {
		t.Fatalf(testValuesAndErrorFormat, r, err)
	}
}

func TestConstantForBoundsAndAliasSchema(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0o755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", "Flag.csv"), []byte("1,ONE\n2,ONE\n2\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#DIM CONST START = 3\nFOR LOCAL,START,1\nNEXT\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, d := range r.Diagnostics {
		seen[d.Code] = true
	}
	if !seen["ERA160"] || !seen["ERA161"] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAmbiguousVariableSizesDoNotBecomeCommandBounds(t *testing.T) {
	test := func(t *testing.T, variableSize string, wantCallTrain, wantEncode bool) {
		t.Helper()
		d := t.TempDir()
		mustMkdir(t, filepath.Join(d, "CSV"), 0o755)
		mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte(variableSize), 0644)
		mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nCALLTRAIN 200\nENCODETOUNI "+strings.Repeat("x", 100)+"\nRETURN\n"), 0644)
		result, err := AnalyzeWithOptions(d, model.Config{Engine: "common"})
		if err != nil {
			t.Fatal(err)
		}
		var callTrain, encode int
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code != "ERA156" {
				continue
			}
			if strings.Contains(diagnostic.Message, "CALLTRAIN") {
				callTrain++
			}
			if strings.Contains(diagnostic.Message, "ENCODETOUNI") {
				encode++
			}
		}
		if (callTrain != 0) != wantCallTrain || (encode != 0) != wantEncode {
			t.Fatalf("diagnostics=%+v, callTrain=%d encode=%d", result.Diagnostics, callTrain, encode)
		}
	}
	t.Run("ambiguous", func(t *testing.T) {
		test(t, "SELECTCOM,100\nselectcom,5000\nRESULT,100\nresult,5000\n", false, false)
	})
	t.Run("known", func(t *testing.T) {
		test(t, "SELECTCOM,100\nRESULT,100\n", true, true)
	})
}

func TestVariableAliasesFollowCSVNamePriority(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0o755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", "Flag.csv"), []byte("1,NAME\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", "Flag.ALS"), []byte("2,NAME\n100,OUTSIDE\n1,ALIAS\n2,ALIAS\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nFLAG:NAME = 1\nFLAG:ALIAS = 1\n"), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code]++
	}
	if seen["ERA158"] != 0 || seen["ERA160"] != 2 || seen["ERA137"] != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConstantExpressionIndexes(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#LOCALSIZE 2\nLOCAL:(1 + 1) = 0\nFLAG:(99 + 1) = 0\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 || !hasDiagnostic(r, "ERA138", 3) || !hasDiagnostic(r, "ERA137", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLocalStringArrayType(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#LOCALSSIZE 1\nLOCALS:0 = 1\nLOCALS:0 '= 1\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA148" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConditionalReturnMakesRemainderOfBranchUnreachable(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nIF FLAG:0\nRETURN\nPRINTL maybe\nENDIF\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionCallCycle(t *testing.T) {
	d := t.TempDir()
	s := "@A\n#FUNCTION\nRETURNF B()\n@B\n#FUNCTION\nRETURNF A()\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Infos != 1 || r.Diagnostics[0].Code != "ERA205" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestUnreachableCallsDoNotReportRecursion(t *testing.T) {
	tests := []string{
		"@A\nRETURN\nCALL A\n",
		"@A\n#FUNCTION\nRETURNF 0\nPRINTV A()\n",
		"@A\nSIF 0\nCALL A\nRETURN\n",
	}
	for _, source := range tests {
		d := t.TempDir()
		mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)
		r, err := Analyze(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range r.Diagnostics {
			if diagnostic.Code == "ERA205" {
				t.Fatalf("dead call formed a recursion cycle: %+v", r.Diagnostics)
			}
		}
	}
}

func TestConditionallyReachableCallReportsRecursion(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@A\nIF FLAG:0\nCALL A\nENDIF\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA205" }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionCallExecutionControlsRecursion(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"RETURNF 0 && USER_F()", false},
		{"RETURNF 1 ? 0 # USER_F()", false},
		{"#DIM USER_COND\nUSER_COND=0\nRETURNF USER_COND && USER_F()", false},
		{"SKIPDISP 1\nPRINTV USER_F()\nRETURNF 0", false},
		{"RETURNF (0 && USER_F()) + USER_F()", true},
		{"RETURNF RAND:2 && USER_F()", true},
	} {
		t.Run(tc.body, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\nPRINTV USER_F()\nRETURN\n@USER_F()\n#FUNCTION\n" + tc.body + "\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			actual := slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA205" })
			if actual != tc.want {
				t.Fatalf("ERA205 = %t, want %t: %+v", actual, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestMacrosAndConditionalCompilation(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMacrosFile), []byte("#DEFINE USER_ALIAS OK\n"), 0644)
	s := "@MAIN\nCALL USER_ALIAS\n[IF_DEBUG]\nCALL MISSING\n[ENDIF]\n@OK\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Defines: map[string]bool{"DEBUG": false}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSkipDisplayInputRequiresProvenStateOnEveryPath(t *testing.T) {
	d := t.TempDir()
	s := `@BAD
SKIPDISP 1
INPUT
@BOTH
IF FLAG
SKIPDISP 1
ELSE
SKIPDISP -1
ENDIF
INPUTS
@MAYBE
IF FLAG
SKIPDISP 1
ENDIF
INPUT
@RESET
SKIPDISP 1
SKIPDISP 0
INPUTS
@CALL
SKIPDISP 1
CALL UNKNOWN
INPUT
@GUARDED
SIF FLAG
SKIPDISP 1
INPUT
@NOSKIP
SKIPDISP 1
NOSKIP
INPUT
ENDNOSKIP
INPUT
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA215" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 10, 33}; !slices.Equal(lines, want) {
		t.Fatalf("ERA215 lines=%v, want %v: %+v", lines, want, r.Diagnostics)
	}
}

func TestFunctionParameterTypesFollowARGSAndDeclarations(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#FUNCTIONS\nRETURNF JOIN(\"a\", \"b\") + LABEL(\"x\")\n@JOIN(ARGS, ARGS:2)\n#FUNCTIONS\nRETURNF ARGS + ARGS:2\n@LABEL(TYPE)\n#FUNCTIONS\n#DIMS TYPE\nRETURNF TYPE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA154" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestIndexChecksIgnoreNestedIndexNamesAndREFDimensions(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN(TABLE)\n#DIM REF TABLE\n#DIM CONST DL = 0\n#DIM CARD_HAND,2,2\nTABLE:0 = CARD_HAND:DL:0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA138" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestFunctionArgumentAutoConvertFollowsEmueraConfig(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("\ufeffユーザー関数の引数に自動的にTOSTRを補完する:YES\n"), 0644)
	s := "@MAIN\nCALL TEXT, 1\n@TEXT(VALUE)\n#DIMS VALUE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA154" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCharacterVariableDimensionsSkipExplicitCharacterIndex(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("CSTR,100\n"), 0644)
	s := "@MAIN\nCSTR:103:2 '= \"ok\"\nIF CSTR:NAME && CSTR:103:2 == \"ok\"\nENDIF\nCSTR:103:101 '= \"bad\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, d := range r.Diagnostics {
		if d.Code == "ERA137" {
			lines = append(lines, d.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInferredArrayInitializerDoesNotLookScalar(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUES = 1, 2\nVALUES:1 = 3\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA138" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}
