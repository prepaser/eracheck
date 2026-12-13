package integration

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestForRangeChecksSafeAffineIndexes(t *testing.T) {
	d := t.TempDir()
	var source strings.Builder
	for i, access := range []string{"I + OFFSET", "1 + I", "I - 1"} {
		source.WriteString("@MAIN_" + strconv.Itoa(i) + "\n#DIM VALUES, 3\n#DIM CONST OFFSET = 1\nFOR I, 0, 3\nVALUES:(" + access + ") = 0\nNEXT\n")
	}
	s := source.String()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA164" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 11, 17}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestForRangeUsesCounterGuardedExecution(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       int
	}{
		{"if reaches invalid index", "IF I < 0\nVALUES:I = 0\nELSE\nPRINTL safe\nENDIF", 1},
		{"if excludes invalid index", "IF I >= 0 && I < 3\nVALUES:I = 0\nENDIF", 0},
		{"continue skips negative index", "SIF I < 0\nCONTINUE\nVALUES:I = 0", 1},
		{"break prevents later access", "IF I < 0\nBREAK\nENDIF\nVALUES:I = 0", 0},
		{"return prevents later access", "IF I < 0\nRETURN\nENDIF\nVALUES:I = 0", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM VALUES, 3\nFOR I, -1, 4\n" + test.body + "\nNEXT\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			var count int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA164" {
					count++
				}
			}
			if count != test.want {
				t.Fatalf("ERA164 count=%d want=%d diagnostics=%+v", count, test.want, result.Diagnostics)
			}
		})
	}
}

func TestForIndexAfterFirstIterationExit(t *testing.T) {
	for _, tc := range []struct {
		control string
		want    bool
	}{
		{"SIF USER_I<0\nBREAK", false},
		{"IF USER_I<0\nRETURN\nENDIF", false},
		{"SIF USER_I<0\nCONTINUE", true},
		{"SIF USER_I<0\nCONTINUE\nSIF USER_I<0\nBREAK", true},
	} {
		t.Run(tc.control, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIM USER_I\n#DIM USER_A,3\nFOR USER_I,-2,5\n" + tc.control + "\nUSER_A:(-1*USER_I-2)=0\nNEXT\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			actual := slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA138" })
			if actual != tc.want {
				t.Fatalf("ERA138 = %t, want %t: %+v", actual, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestForRangeDoesNotReachLaterAffineFailureAfterEarlierFault(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUES,3\nFOR I,0,3\nVALUES:(I+1)=0\nVALUES:(I-1)=0\nNEXT\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" && diagnostic.Line == 4 {
			t.Fatal("iteration two cannot follow the failure at iteration zero")
		}
	}
	for _, statement := range []string{"VALUES:(I+1)=0\n", "VALUES:(I-1)=0\n"} {
		control := strings.Replace(source, statement, "", 1)
		result, _ := analyzeAllAudits(t, control)
		assertNoUnexpectedErrors(t, result)
		if !hasDiagnostic(result, "ERA164", 4) {
			t.Fatalf("isolated range access did not produce ERA164: %+v", result.Diagnostics)
		}
	}
}

func TestForRangeUsesSourceBackedDeclarationDimensions(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("#DIM CONST USER_LIMIT = 2\n"), 0o644)
	s := "@MAIN\n\n#DIM VALUES, USER_LIMIT + 1\nFOR I, 0, 5\nVALUES:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "ERA164" {
		t.Fatalf("symbolic declaration did not produce the certified range diagnostic: %+v", r.Diagnostics)
	}
}

func TestForRangeUsesLiteralInitializerExtent(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUES = 0, 0, 0\nFOR I, 0, 5\nVALUES:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "ERA164" {
		t.Fatalf("initializer declaration did not produce the certified range diagnostic: %+v", r.Diagnostics)
	}
}

func TestForRangeUsesScopedGlobalDimensionEvidence(t *testing.T) {
	for _, prefix := range []string{"", "#DIM DYNAMIC USER_LIMIT\n", "#DIM CONST USER_LIMIT = 3\n#DIM CONST USER_LIMIT = 3\n"} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "sizes.erh"), []byte("#DIM CONST USER_LIMIT = 3\n"), 0o644)
		source := "@BEFORE\n#DIM CONST USER_OTHER_LIMIT = 1\nRETURN\n@MAIN\n" + prefix + "#DIM VALUES, USER_LIMIT\nFOR I, 0, 4\nVALUES:I = 0\nNEXT\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
		result, err := Analyze(root)
		if err != nil {
			t.Fatal(err)
		}
		var count int
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA164" {
				count++
			}
		}
		want := 0
		if prefix == "" {
			want = 1
		}
		if count != want {
			t.Fatalf("prefix=%q: range warnings=%d want=%d: %+v", prefix, count, want, result.Diagnostics)
		}
	}
}

func TestForRangeSkipsNonAffineOrOverflowingIndexes(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUES, 3\n#DIM CONST MAX = 9223372036854775807\nFOR I, 0, 3\nVALUES:(1 - I) = 0\nVALUES:(I * 2) = 0\nVALUES:(I + MAX) = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA164" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestForRangeProofRejectsControlAndCounterMutation(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n#DIM USER_FLAG,2\nFOR I, 0, 3\nIF USER_FLAG:0\nUSER_FLAG:I = 0\nENDIF\nNEXT\n",
		"@MAIN\n#DIM USER_FLAG,2\nFOR I, 0, 3\nI += 1\nUSER_FLAG:I = 0\nNEXT\n",
	} {
		d := t.TempDir()
		mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0o644)
		r, err := Analyze(d)
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, r)
		for _, diagnostic := range r.Diagnostics {
			if diagnostic.Code == "ERA164" {
				t.Fatalf("unverified FOR body produced ERA164: %+v", r.Diagnostics)
			}
		}
	}
}

func TestForRangeHonorsShortCircuitAffineGuards(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM VALUES, 5
#DIM ENTRIES, 10
#DIM PARTS, 51
FOR LOOP_NUM, 1, 5
SIF LOOP_NUM - 2 > 0 && VALUES:(LOOP_NUM - 2)
SIF LOOP_NUM - 3 > 0 && VALUES:(LOOP_NUM - 3)
NEXT
FOR ENTRY_INDEX, 0, 10
SIF ENTRIES:(ENTRY_INDEX + 1) == 0
NEXT
FOR PART_INDEX, 0, 2
SIF PARTS:PART_INDEX != 0
CONTINUE
IF PARTS:(PART_INDEX - 1)
ENDIF
NEXT
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA164" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int(nil); !slices.Equal(lines, want) {
		t.Fatalf("ERA164 lines = %v, want %v: %+v", lines, want, r.Diagnostics)
	}
}
func TestForRangeSourceDeclarationFamilies(t *testing.T) {
	for _, test := range []struct {
		declaration, access string
	}{
		{"#DIMS NAMES, 3", "PRINTS NAMES:I"},
		{"#DIM VALUES, 3 = 1, 2, 3", "VALUES:I = 0"},
		{"{\n#DIMS CONST NAMES =\n\"one\",\n\"two\",\n\"three\"\n}", "PRINTS NAMES:I"},
	} {
		for _, limit := range []string{"3", "4", "ARG"} {
			source := "@MAIN\n" + test.declaration + "\nFOR I, 0, " + limit + "\n" + test.access + "\nNEXT\n"
			result, audit := analyzeAllAudits(t, source)
			var warnings int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA164" {
					warnings++
				}
			}
			want := 0
			if limit == "4" {
				want = 1
			}
			if warnings != want {
				t.Fatalf("%s, limit=%s: range diagnostics=%d want=%d: %+v; outcomes=%+v", test.declaration, limit, warnings, want, result.Diagnostics, audit.ProofOutcomes)
			}
		}
	}
}

func TestForRangeChecksCompleteIteration(t *testing.T) {
	for _, tail := range []string{"BREAK", "RETURN", "I = 4", "CALL CHANGE(I)", "VALUES:I = CHANGE(I)"} {
		source := "@MAIN\n#DIM VALUES = 0, 0, 0\nFOR I, 0, 4\nVALUES:I = 0\n" + tail + "\nNEXT\n"
		result, _ := analyzeAllAudits(t, source)
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA164" {
				t.Fatalf("late control/effect ignored: %s: %+v", tail, result.Diagnostics)
			}
		}
	}
}

func TestForRangeRejectsConditionalReadsAndRefCounters(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n#DIM VALUES, 3\nFOR I, -1, 3\nRESULT = I < 0 || VALUES:I\nNEXT\n",
		"@MAIN\n#DIM VALUES, 3\nFOR I, -1, 3\nRESULT = I >= 0 && VALUES:I\nNEXT\n",
		"@MAIN\n#DIMS NAMES, 3\nFOR I, -1, 3\nPRINTS I == -1 ? \"\" # NAMES:I\nNEXT\n",
		"@MAIN\n#DIM USER_DATA,1\nCALL WORK,USER_DATA\nRETURN\n@WORK(USER_INDEX)\n#DIM REF USER_INDEX,0\n#DIM VALUES,3\nFOR USER_INDEX,0,4\nVALUES:USER_INDEX=4\nNEXT\nRETURN\n",
	} {
		result, _ := analyzeAllAudits(t, source)
		assertNoUnexpectedErrors(t, result)
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA164" {
				t.Fatalf("conditional read/REF counter was certified: %s: %+v", source, result.Diagnostics)
			}
		}
	}
}
