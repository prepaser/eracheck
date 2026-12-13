package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeFactLineageKeepsCertifiedLiteralTransitions(t *testing.T) {
	for _, test := range []struct {
		name, character, source string
		line                    int
	}{
		{
			name: "direct assignment",
			source: `@MAIN
#DIM VALUE
VALUE = 2
IF VALUE != 2
ENDIF
`,
			line: 4,
		},
		{
			name:      "character transition",
			character: "NO,1\nCFLAG,0,0\n",
			source: `@MAIN
DELALLCHARA
ADDCHARA 1
IF CHARANUM != 1
ENDIF
`,
			line: 4,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if test.character != "" {
				mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
				mustWriteFile(t, filepath.Join(dir, "CSV", "Chara.csv"), []byte(test.character), 0o644)
			}
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !era200Lines(result)[test.line] {
				t.Fatalf("missing lineage-certified diagnostic: %#v", result.Diagnostics)
			}
		})
	}
}

func TestRuntimeFactLineageCertifiesExactArrayJoins(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want bool
	}{
		{
			name: "same value on every branch",
			body: "IF FLAG:0\nTABLE:0 = 2\nELSE\nTABLE:0 = 2\nENDIF",
			want: true,
		},
		{
			name: "different branch value",
			body: "IF FLAG:0\nTABLE:0 = 2\nELSE\nTABLE:0 = 3\nENDIF",
		},
		{
			name: "unwritten branch",
			body: "IF FLAG:0\nTABLE:0 = 2\nENDIF",
		},
		{
			name: "dynamic alias invalidation",
			body: "TABLE:0 = 2\nTABLE:FLAG:0 = 3",
		},
		{
			name: "sibling element write",
			body: "TABLE:0 = 2\nTABLE:1 = 3",
			want: true,
		},
		{
			name: "compound assignment",
			body: "TABLE:0 = 1\nTABLE:0 += 1",
			want: true,
		},
		{
			name: "named setter",
			body: "SETVAR \"TABLE:0\", 2",
			want: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIM TABLE,2\n" + test.body + "\nIF TABLE:0 != 2\nPRINTL dead\nENDIF\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			line := strings.Count(source[:strings.Index(source, "IF TABLE:0")], "\n") + 1
			if got := era200Lines(result)[line]; got != test.want {
				t.Fatalf("ERA200 = %v, want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestRuntimeFactLineagePreservesDisjointScalarMutation(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
#DIM VALUE
#DIM OTHER
IF FLAG:0
VALUE = 1
ELSE
VALUE = 1
ENDIF
OTHER = 2
IF VALUE != 1
PRINTL dead
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[10] {
		t.Fatalf("disjoint scalar mutation lost lineage: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineagePreservesDifferentBaseDynamicMutation(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
#DIM VALUE
#DIM OTHER,2
IF FLAG:0
VALUE = 1
ELSE
VALUE = 1
ENDIF
OTHER:FLAG:1 = 2
IF VALUE != 1
PRINTL maybe
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[10] {
		t.Fatalf("different-base dynamic mutation lost lineage: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineagePreservesCertifiedConditionCall(t *testing.T) {
	dir := t.TempDir()
	source := `@IDENT(ARG)
#FUNCTION
RETURNF ARG
@MAIN
#DIM VALUE
IF FLAG:0
VALUE = 1
ELSE
VALUE = 1
ENDIF
IF IDENT(0)
ENDIF
IF VALUE != 1
PRINTL dead
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[13] {
		t.Fatalf("certified condition call lost lineage: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineageCertifiesAdjacentImplicitCharacterWrite(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\nCFLAG:0 = 2\nIF CFLAG:0 != 2\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[3] {
		t.Fatalf("source-bound character identity was not certified: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineageRejectsArrayAliasesAndOptionalCalls(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		line   int
	}{
		{
			name: "named index alias",
			source: `@MAIN
#DIM CONST INDEX = 0
#DIM TABLE,2
TABLE:INDEX = 2
IF TABLE:INDEX != 2
PRINTL maybe
ENDIF
`,
			line: 5,
		},
		{
			name: "optional call",
			source: `@TOUCH
RETURN
@MAIN
#DIM TABLE,2
TABLE:0 = 2
TRYCALL TOUCH
IF TABLE:0 != 2
PRINTL maybe
ENDIF
`,
			line: 7,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if era200Lines(result)[test.line] {
				t.Fatalf("uncertain array lineage was certified: %#v", result.Diagnostics)
			}
		})
	}
}

func TestRuntimeFactLineageCertifiesSIFInterval(t *testing.T) {
	for _, test := range []struct {
		condition string
		want      bool
	}{
		{condition: "VALUE > 1", want: true},
		{condition: "VALUE > 0", want: false},
	} {
		dir := t.TempDir()
		source := "@MAIN\n#DIM VALUE\nVALUE = 0\nSIF SOURCE:0:0\nVALUE += 1\nIF " + test.condition + "\nPRINTL live\nELSE\nPRINTL alternate\nENDIF\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := era200Lines(result)[6]; got != test.want {
			t.Fatalf("%s ERA200 = %v, want %v: %#v", test.condition, got, test.want, result.Diagnostics)
		}
	}
}

func TestRuntimeFactLineageCertifiesJoinedIfElseIfElseValue(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
#DIM VALUE
VALUE = 0
IF FLAG:0
VALUE += 1
ELSEIF FLAG:1
VALUE += 1
ELSE
VALUE += 1
ENDIF
IF VALUE != 1
PRINTL dead
ENDIF
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[11] {
		t.Fatalf("missing branch-lineage diagnostic: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineageRejectsUncertainJoinedBranchValue(t *testing.T) {
	for _, test := range []struct {
		name, body string
	}{
		{
			name: "different branch value",
			body: "VALUE += 1\nELSEIF FLAG:1\nVALUE += 2\nELSE\nVALUE += 1",
		},
		{
			name: "unwritten branch",
			body: "VALUE += 1\nELSEIF FLAG:1\nELSE\nVALUE += 1",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIM VALUE\nVALUE = 0\nIF FLAG:0\n" + test.body +
				"\nENDIF\nIF VALUE != 1\nPRINTL maybe\nENDIF\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if lines := era200Lines(result); len(lines) != 0 {
				t.Fatalf("uncertain branch value produced ERA200: %#v", result.Diagnostics)
			}
		})
	}
}

func TestRuntimeFactLineageRejectsOptionalCallAfterJoinedBranchValue(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@OPAQUE
RETURN
@MAIN
#DIM VALUE
VALUE = 0
IF FLAG:0
VALUE += 1
ELSEIF FLAG:1
VALUE += 1
ELSE
VALUE += 1
ENDIF
TRYCALL OPAQUE
IF VALUE != 1
PRINTL maybe
ENDIF
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if era200Lines(result)[14] {
		t.Fatalf("optional call preserved branch lineage: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineagePreservesJoinedFactAcrossCertifiedCall(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@TOUCH
#DIM OTHER
OTHER = 1
@MAIN
#DIM VALUE
VALUE = 1
IF FLAG:0
CALL TOUCH
ENDIF
IF VALUE != 1
PRINTL dead
ENDIF
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[10] {
		t.Fatalf("certified call did not preserve joined fact: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineageCrossesOnlyExactCertifiedCalls(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testGlobalFile), []byte("#DIM GLOBAL USER_G\n#DIM GLOBAL OTHER\n"), 0o644)
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@TOUCH
OTHER = 1
@SET
USER_G = 2
@SET_REF(USER_REF)
#DIM REF USER_REF
USER_REF = 2
@MAIN
#DIM VALUE
#DIM USER_REF
VALUE = 2
CALL TOUCH
IF VALUE != 2
ENDIF
CALL SET
IF USER_G != 2
ENDIF
USER_REF = 1
CALL SET_REF(USER_REF)
IF USER_REF != 2
ENDIF
TRYCALL SET
IF USER_G != 2
ENDIF
`), 0o644)

	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	lines := era200Lines(result)
	for _, line := range []int{13, 16, 20} {
		if !lines[line] {
			t.Fatalf("missing call-lineage diagnostic at line %d: %#v", line, result.Diagnostics)
		}
	}
	if lines[23] {
		t.Fatalf("optional call crossed runtime lineage: %#v", result.Diagnostics)
	}
}

func TestRuntimeFactLineageCertifiesArrayElementCallPostState(t *testing.T) {
	root := t.TempDir()
	result, audit := analyzeAuditFiles(t, root, map[string][]byte{
		".eracheckrc":  []byte("engine=emuera-em\n"),
		testGlobalFile: []byte("#DIM GLOBAL TABLE,2\n"),
		testMainFile: []byte(`@SET
SETVAR "TABLE:0", 2
@SET_REF(USER_REF)
#DIM REF USER_REF
USER_REF:0 = 2
@MAIN
#DIM LOCAL_TABLE,2
CALL SET
IF TABLE:0 != 2
PRINTL dead
ENDIF
CALL SET_REF(LOCAL_TABLE)
IF LOCAL_TABLE:0 != 2
PRINTL dead
ENDIF
`),
	})
	assertNoUnexpectedErrors(t, result)
	lines := era200Lines(result)
	for _, line := range []int{9, 13} {
		if !lines[line] {
			t.Fatalf("missing array post-state diagnostic at line %d: %#v; audit: %+v", line, result.Diagnostics, audit)
		}
	}
}
