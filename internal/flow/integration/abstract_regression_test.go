package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	model "github.com/prepaser/eracheck/internal/model"
)

func TestReadonlyBuiltinsRejectDirectMutation(t *testing.T) {
	var source strings.Builder
	source.WriteString(testMainHeader)
	names := contracts.ReadonlyBuiltinVariables()
	for _, name := range []string{"CHARANUM", "ITEMPRICE", "RAND", "__FILE__"} {
		if !slices.Contains(names, name) {
			t.Fatalf("readonly builtin %s missing", name)
		}
	}
	for _, name := range names {
		fmt.Fprintf(&source, "%s = 0\n", name)
	}
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source.String()), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA216" {
			seen[diagnostic.Message] = true
		}
	}
	if len(seen) != len(names) {
		t.Fatalf("got %d unique diagnostics for %d built-ins: %+v", len(seen), len(names), result.Diagnostics)
	}
}

func TestExistCSVExactResultProduction(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "CSV", "Chara1.csv"), []byte("NO,1\nCFLAG,0,0\n"), 0o644)
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeffSPキャラを使用する:NO\nサブディレクトリを検索する:NO\n"), 0o644)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_N
USER_N = 1 / EXISTCSV(9)
RETURN
@USER_CHECK
IF EXISTCSV(1)
PRINTL reachable
ELSE
PRINTL unreachable
ENDIF
`), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	division, condition := false, false
	for _, diagnostic := range result.Diagnostics {
		division = division || diagnostic.Code == "ERA146" && diagnostic.Line == 3
		condition = condition || diagnostic.Code == "ERA200" && diagnostic.Line == 6
	}
	if !division || !condition {
		t.Fatalf("EXISTCSV division=%v condition=%v: %#v", division, condition, result.Diagnostics)
	}
}

func TestAbstractFlowTracksIncrement(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_X\nUSER_X = 0\nUSER_X ++\nIF USER_X\nPRINTL reachable\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDataTableReservedIDColumnWarning(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
DT_CELL_SET "db", 0, "id", 1
DT_CELL_SET "db", 0, "ID", 1
DT_COLUMN_REMOVE "db", "id"
DT_COLUMN_REMOVE "db", "ID"
DT_ROW_ADD "db", "id", 1
DT_ROW_SET "db", 0, "id", 1
DT_ROW_ADD "db", "ID", 1
DT_ROW_SET "db", 0, "ID", 1
DT_CELL_SET "db", 0, "name", "x"
DT_COLUMN_REMOVE "db", "name"
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA212" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5, 6, 7}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestXMLMutationRequiresVariableTarget(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIMS XML
XML_SET "<x/>", "/x", "v"
XML_ADDNODE STRFORM("<x/>"), "/x", "<y/>"
XML_REMOVEATTRIBUTE "<x/>", "/x/@a"
XML_REPLACE "<x/>", "/x", "<y/>"
XML_SET XML, "/x", "v"
XML_ADDNODE XML, "/x", "<y/>"
XML_REMOVEATTRIBUTE XML, "/x/@a"
XML_REPLACE XML, "/x", "<y/>"
XML_SET 0, "/x", "v"
XML_REPLACE "key", "<x/>"
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5, 6}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayMethodTargetContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_A, 2
#DIM USER_N, 2, 2
#DIMS USER_S, 2
SUMARRAY USER_S
MAXARRAY USER_N
MATCH USER_N, 1
MATCH USER_S, 1
FINDELEMENT USER_S, 1
INRANGEARRAY USER_S, 0, 1
MAXCARRAY USER_A
SUMARRAY USER_A
MAXARRAY USER_A
MATCH USER_S, "x"
FINDELEMENT USER_S, "x"
INRANGEARRAY USER_A, 0, 1
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 6, 7, 8, 9, 10, 11}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinConfigValueTypes(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
#DIMS USER_S
USER_N = GETCONFIG("FONTNAME")
USER_S '= GETCONFIGS("WINDOWX")
USER_N = GETCONFIG("WINDOWX")
USER_S '= GETCONFIGS("FONTNAME")
USER_N = GETCONFIG("Window width")
USER_S '= GETCONFIGS("Font name")
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRejectedAssignmentsDoNotFeedAbstractFlow(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM CONST LOCKED = 0
LOCKED = 1
IF LOCKED == 1
PRINTL invalid continuation
ENDIF
CHARANUM = -1
IF CHARANUM < 0
PRINTL invalid continuation
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 4 || diagnostic.Line == 8) {
			t.Fatalf("rejected assignment contaminated flow: %+v", r.Diagnostics)
		}
	}
}

func TestRejectedNamedMutationDoesNotProduceExactSuccess(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM CONST LOCKED = 0
IF SETVAR("LOCKED", 1)
PRINTL invalid continuation
ENDIF
IF SETVAR(DYNAMIC_NAME, 1)
PRINTL uncertain continuation
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 3 || diagnostic.Line == 6) {
			t.Fatalf("uncertified SETVAR produced exact success: %+v", r.Diagnostics)
		}
	}
}

func TestReadonlyBuiltinCommandTargetsAndWritableLocal(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
LINECOUNT = 1
++LINECOUNT
LINECOUNT--
FOR LINECOUNT, 0, 10
NEXT
POWER LINECOUNT, 2, 3
TIMES LINECOUNT, 1.5
PRINTDATA LINECOUNT
ENDDATA
STRDATA LINECOUNT
ENDDATA
PRINTCPERLINE LINECOUNT
SAVENOS LINECOUNT
ARRAYSORT LINECOUNT
ARRAYREMOVE LINECOUNT, 0, 1
ARRAYSHIFT LINECOUNT, 1, 0
VARSET LINECOUNT, 0
CVARSET LINECOUNT
SETBIT LINECOUNT, 1
CLEARBIT LINECOUNT, 1
INVERTBIT LINECOUNT, 1
SPLIT "a", ",", LINECOUNT, LINECOUNT
HTML_TAGSPLIT "<b>", LINECOUNT, LINECOUNT
SWAP LINECOUNT, LINECOUNT
@SHADOW
#DIM USER_COUNT
USER_COUNT = 1
++USER_COUNT
POWER USER_COUNT, 2, 3
VARSET USER_COUNT, 0
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if hasAnyDiagnostic(r, "ERA170") {
		t.Fatalf("invalid writable-local declaration: %+v", r.Diagnostics)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA216" {
			lines = append(lines, diagnostic.Line)
		}
	}
	want := []int{
		2, 3, 4, 5, 7, 8, 9, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
		23, 23, 24, 24, 25, 25,
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayMethodRuntimeRanges(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM GLOBAL_VALUES,3\n"), 0o644)

	s := `@MAIN
#DIM USER_A,3
#DIM USER_M,2,3
#DIMS USER_S,3
#DIM CONST BAD = -1
SUMARRAY USER_A,-1
SUMARRAY USER_A,0,4
SUMARRAY USER_M:1,0,4
MAXARRAY USER_A,4
MATCH USER_S,"x",0,4
FINDELEMENT USER_A,1,BAD
FINDLASTELEMENT USER_A,1,0,4
INRANGEARRAY USER_A,0,2,4
SUMARRAY GLOBAL_VALUES,0,4
STRJOIN USER_A,",",-1
STRJOIN USER_A,",",2,2
SUMARRAY USER_A,3,3
SUMARRAY USER_A,,3
MAXARRAY USER_A,0,3
STRJOIN USER_A,",",3,0
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayMethodRejectsNegativeBoundsWithoutKnownLength(t *testing.T) {
	d := t.TempDir()
	s := `@CHECK(TABLE)
#DIM REF TABLE
SUMARRAY TABLE,-1
MATCH TABLE,0,0,-1
STRJOIN TABLE,",",0,-1
FINDLASTELEMENT TABLE,0,1,999
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCharacterArrayMethodCertainContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_A,3
#DIM CONST BAD = -1
SUMCARRAY USER_A
CMATCH 1,1
FINDCHARA USER_A,1
SUMCARRAY CFLAG,BAD
MAXCARRAY CFLAG,0,BAD
CMATCH CFLAG,1,BAD
FINDCHARA CFLAG,1,0,BAD
INRANGECARRAY CFLAG,0,1,BAD
SUMCARRAY CFLAG
CMATCH CFLAG,1
FINDCHARA CFLAG,1
SUMCARRAY CFLAG,2147483647
SUMCARRAY CFLAG,0,2147483648
FINDCHARA CFLAG,1,2147483647
FINDCHARA CFLAG,1,0,2147483648
SUMCARRAY CFLAG,0,2147483647
FINDCHARA CFLAG,1,0,2147483647
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 17, 18}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinReferenceArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
#DIM NS, 2
#DIMS USER_S, 2
#DIM USER_M, 5, 5
GETNUM 1, "x"
STRJOIN "x"
REGEXPMATCH "x", "x", 1, USER_S
XML_GET 0, "/", 1, 1
ENUMFUNCWITH "x", 1
DT_COLUMN_NAMES "d", USER_N
DT_SELECT "d", , , USER_S
DT_TOXML "d", USER_N
MAP_GETKEYS "m", USER_N, 1
DT_ROW_REMOVE "d", 1, 1
GDRAWG 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, USER_S
GDRAWSPRITE 0, "s", 0, 0, 1, 1, USER_S
DT_ROW_ADD "d", USER_N, NS, 1
DT_ROW_SET "d", 0, USER_N, NS, 1
GETNUM USER_N, "x"
STRJOIN USER_S
REGEXPMATCH "x", "x", USER_N, USER_S
XML_GET 0, "/", USER_S, 1
ENUMFUNCWITH "x", USER_S
DT_COLUMN_NAMES "d", USER_S
DT_SELECT "d", , , NS
DT_TOXML "d", USER_S:0
MAP_GETKEYS "m", USER_S, 1
DT_ROW_REMOVE "d", NS, 1
GDRAWG 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, USER_M
GDRAWSPRITE 0, "s", 0, 0, 1, 1, USER_M
DT_ROW_ADD "d", USER_S, NS, 1
DT_ROW_SET "d", 0, USER_S, NS, 1
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRemainingBuiltinMethodContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
#DIM USER_K,2
#DIMS NAMES,2
#DIMS USER_S
USER_N = ALLSAMES(1, "x")
USER_N = GROUPMATCH(1)
USER_N = GETNUMB("x")
USER_N = FINDCHARA(CFLAG)
ARRAYMSORT 1
USER_N = ARRAYMSORTEX("USER_K", "names")
ERDNAME "x", 0
USER_N = DT_ROW_ADD("d", "name")
USER_N = DT_ROW_SET("d", 0, "name")
REPLACE "x", "y"
USER_N = CBGSETBUTTONSPRITE(0, "a", "b", 0, 0)
USER_N = GETMETH(1)
MOUSESKIP
ARRAYMSORT USER_K
USER_N = ARRAYMSORTEX(USER_K, NAMES)
USER_N = ALLSAMES("x", "y")
USER_N = GROUPMATCH(1, 2)
USER_N = GETNUMB("A", "B")
USER_N = FINDCHARA(CFLAG, 0)
ERDNAME USER_K, 0
USER_N = DT_ROW_ADD("d")
USER_N = DT_ROW_SET("d", 0)
REPLACE "x", "y", "z"
USER_N = CBGSETBUTTONSPRITE(0, "a", "b", 0, 0, 1)
USER_N = GETMETH("F")
MESSKIP
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}; r.Errors != len(want) || !slices.Equal(codes["ERA178"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 1 || !slices.Equal(codes["ERA195"], []int{18}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGetMethKnownReturnType(t *testing.T) {
	d := t.TempDir()
	s := `@NUMBER
#FUNCTION
RETURNF 1
@TEXT
#FUNCTIONS
RETURNF "x"
@TEXTARG(ARG)
#FUNCTIONS
RETURNF "x"
@MAIN
#DIM USER_N
#DIMS USER_S
USER_N = GETMETH("TEXT", 0)
USER_S '= GETMETHS("NUMBER", "default")
USER_N = GETMETH("NUMBER", 0)
USER_S '= GETMETHS("TEXT", "default")
USER_N = GETMETH(RESULTS, 0)
USER_N = GETMETH("UNKNOWN", 0)
USER_N = GETMETH("TEXTARG", 0)
USER_N = GETMETH("TEXT", 0, 1)
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{13, 14, 19, 20}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGetMethKnownTargetSignatures(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
USER_N = GETMETH("F")
USER_N = GETMETH("ABS", 0, 1)
RETURN
@F
#FUNCTION
RETURNF 1
@ABS(ARG)
#FUNCTION
RETURNF ARG
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("known dynamic targets produced diagnostics: %+v", r.Diagnostics)
	}
}

func TestHotkeyStateNegativeArguments(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
USER_N = HOTKEY_STATE_INIT(-1)
USER_N = HOTKEY_STATE(-1, 0)
USER_N = HOTKEY_STATE_INIT(0)
USER_N = HOTKEY_STATE(0, 0)
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayMultiSortExKeyContracts(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM GLOBAL_MATRIX,2,2\n#DIM CONST GLOBAL_FIXED,2 = 1,2\n"), 0644)
	s := `@MAIN
#DIM USER_N
#DIM USER_K,2
#DIM ONE
#DIM MATRIX,2,2
#DIM CONST FIXED,2 = 1,2
#DIMS NAMES,2
USER_N = ARRAYMSORTEX(1, NAMES)
USER_N = ARRAYMSORTEX(MATRIX, NAMES)
USER_N = ARRAYMSORTEX(FIXED, NAMES)
USER_N = ARRAYMSORTEX("GLOBAL_MATRIX", NAMES)
USER_N = ARRAYMSORTEX("GLOBAL_FIXED", NAMES)
USER_N = ARRAYMSORTEX(FLAG, NAMES)
USER_N = ARRAYMSORTEX(USER_K, NAMES)
USER_N = ARRAYMSORTEX(ONE, NAMES)
USER_N = ARRAYMSORTEX("UNKNOWN", NAMES)
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{8, 9, 10, 11, 12}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDoTrainLiteralRange(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("TRAINNAME,100\n"), 0644)
	s := "@MAIN\nDOTRAIN -1\nDOTRAIN 100\nDOTRAIN 99\nDOTRAIN TRAIN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCallTrainLiteralRange(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("SELECTCOM,100\n"), 0644)
	s := "@MAIN\nCALLTRAIN -1\nCALLTRAIN 100\nCALLTRAIN 99\nCALLTRAIN COUNT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEncodeToUniLiteralResultCapacity(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("RESULT,100\n"), 0644)
	s := "@MAIN\nENCODETOUNI " + strings.Repeat("a", 100) + "\nENCODETOUNI abc\nENCODETOUNI a{N}cd\nENCODETOUNI a\\ncd\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestOptionalBuiltinExpressionMethodContracts(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(d, "CSV", "Chara1.csv"), []byte("NO,1\n"), 0644)
	s := "@MAIN\n#DIM USER_N\nUSER_N = CSVNAME(\"x\")\nUSER_N = CSVBASE(1, \"x\")\nUSER_N = HTML_STRINGLEN(1)\nUSER_N = GDRAWTEXT(0, 1)\nUSER_N = GETCHARA()\nUSER_N = OUTPUTLOG(1)\nUSER_N = CSVNAME(1,)\nUSER_N = HTML_GETPRINTEDSTR()\nUSER_N = BITMAP_CACHE_ENABLE()\nUSER_N = OUTPUTLOG()\nUSER_N = GSETFONT(0, \"x\",,)\nUSER_N = BITMAP_CACHE_ENABLE(1)\nUSER_N = HOTKEY_STATE_INIT()\nUSER_N = HOTKEY_STATE_INIT(0)\nUSER_N = HOTKEY_STATE_INIT(ARG)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5, 6, 7, 8, 11, 15}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestVariableTargetCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_V\n#DIM USER_W\nSETBIT USER_V,1,2,63\nSETBIT 1,0\nSETBIT USER_V,64\nFOR 1,0,1\nNEXT\nFOR USER_V,0\nNEXT\nFOR USER_V,0,\"bad\"\nNEXT\nVARSET 1\nVARSET USER_V,0,0,1,2\nSWAP USER_V,1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 6, 7, 9, 11, 13, 15}; r.Errors != len(want) || r.Warnings != 1 || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestVariableTargetCommandsUseLocalTypesAndMutability(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS USER_S\n#DIMS USER_T\n#DIM USER_N\n#DIM CONST USER_C = 1\nFOR USER_S,0,1\nNEXT\nFOR USER_C,0,1\nNEXT\nVARSET USER_C,0\nVARSET USER_N,\"bad\"\nVARSET USER_S,1\nSETBIT USER_S,1\nSETBIT USER_C,1\nSWAP USER_S,USER_N\nSWAP USER_C,USER_N\nVARSET USER_S,\"ok\"\nSWAP USER_S,USER_T\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{6, 8, 10, 11, 12, 13, 14, 15, 16}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestVarsetLocalRangeBoundary(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#DIM USER_A,3\nVARSET USER_A,0,0,3\nVARSET USER_A,0,0,4\nVARSET USER_A,0,-1,3\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA138" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMultiBitCommandsUpdateAbstractState(t *testing.T) {
	d := t.TempDir()
	s := "@SET\nV = 0\nSETBIT V,1,2\nIF V == 6\nENDIF\n@CLEAR\nV = 6\nCLEARBIT V,1,2\nIF V == 0\nENDIF\n@INVERT\nV = 0\nINVERTBIT V,0,3\nIF V == 9\nENDIF\n@UNKNOWN\nV = 0\nSETBIT V,1,UNKNOWN\nIF V == 2\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 9, 14}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestVarsetRangePreservesAndUpdatesTrackedElements(t *testing.T) {
	d := t.TempDir()
	s := "@TAILBASE\nV = 1\nVARSET V,0,1,3\nIF V == 1\nENDIF\n@TAILELEMENT\nV:1 = 7\nVARSET V,0,1,3\nIF V:1 == 0\nENDIF\n@HEAD\nV = 1\nVARSET V,0,0,3\nIF V == 0\nENDIF\n@UNKNOWN\nV = 1\nVARSET V,0,START,END\nIF V == 1\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			if !strings.Contains(diagnostic.Message, "true") {
				t.Fatalf("range update inferred the wrong branch: %+v", diagnostic)
			}
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 14}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEventFunctionsCannotDeclareArguments(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@EVENTFIRST()\n@EVENTLOAD(ARG)\n@EVENTSHOP[1]\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA179" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{1, 2, 3}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSystemFunctionsCannotDeclareArguments(t *testing.T) {
	d := t.TempDir()
	s := "@SHOW_STATUS(ARG)\n@COM12()\n@COM_ABLE3(ARG)\n@ABLUP4(ARG)\n@COM_NAME(ARG)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA047" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{1, 2, 3, 4}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, engine := range []string{"common", testEngine1824} {
		r, err := AnalyzeWithOptions(d, model.Config{Engine: engine})
		if err != nil || slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA047" }) {
			t.Fatalf("%s: %+v, %v", engine, r.Diagnostics, err)
		}
	}
}

func TestCommaStyleFunctionArgumentsAreModeled(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "globals.erh"), []byte("#DIM GLOBAL_ONE\n#DIM GLOBAL_TWO\n#DIMS PROJECT_VALUE\n"), 0644)
	s := "@MAIN\nCALL TARGET, \"num\", 1\nCALL REQUIRED, 1\nCALL OPAQUE, \"unknown\"\n@TARGET, LEFT, RIGHT\n#DIM LEFT\n#DIMS RIGHT\n@REQUIRED, GLOBAL_ONE, GLOBAL_TWO\n@OPAQUE, PROJECT_VALUE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 1 || r.Warnings != 2 || codes["ERA174"] != 1 || codes["ERA154"] != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMalformedFunctionArgumentSyntax(t *testing.T) {
	d := t.TempDir()
	s := "@BAD ARG\n@TRAIL(ARG) junk\n@EMPTY[]\n@OMITTED[1,,2]\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA050" {
			count++
		}
	}
	if r.Errors != 4 || count != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSystemFunctionsCannotBeExpressionFunctions(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTFIRST\n#FUNCTION\n@SHOW_STATUS\n#FUNCTIONS\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 2 || !hasDiagnostic(r, "ERA048", 2) || !hasDiagnostic(r, "ERA048", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionFunctionRejectsMethodUnsafeTransfers(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE\n#FUNCTION\nRETURN\n@TEXT\n#FUNCTIONS\nRETURNFORM 1\n@LOAD\n#FUNCTION\nLOADDATA 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA051" {
			count++
		}
		if diagnostic.Code == "ERA132" {
			t.Fatalf("obsolete advisory duplicated loader error: %+v", r.Diagnostics)
		}
	}
	if r.Errors != 3 || count != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionFunctionNameCannotStartWithDigit(t *testing.T) {
	d := t.TempDir()
	s := "@1VALUE\n#FUNCTION\n@１TEXT\n#FUNCTIONS\n@2COMMAND\nRETURN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em", Encoding: "utf-8"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	var malformed []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA053" {
			lines = append(lines, diagnostic.Line)
		}
		if diagnostic.Code == "ERA050" {
			malformed = append(malformed, diagnostic.Line)
		}
	}
	if !slices.Equal(malformed, []int{1, 5}) || !slices.Equal(lines, []int{2, 4}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestASCIIDigitLabelNamesAreLoaderErrors(t *testing.T) {
	d := t.TempDir()
	s := "@1COMMAND\n$2LABEL\n@３FULLWIDTH\n$４FULLWIDTH\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em", Encoding: "utf-8"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA050" || diagnostic.Code == "ERA055" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if r.Infos != 0 || r.Errors != 2 || !slices.Equal(lines, []int{1, 2}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionFunctionMarkersCannotConflict(t *testing.T) {
	d := t.TempDir()
	s := "@NUMBER\n#FUNCTION\n#FUNCTIONS\n@STRING\n#FUNCTIONS\n#FUNCTIONS\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 1 || r.Warnings != 1 || codes["ERA056"] != 1 || codes["ERA131"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestColonDoesNotDeclareLocalLabel(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n:INVALID\n[SKIPSTART]\n:SKIPPED\n[SKIPEND]\nGOTO VALID\n$VALID\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA054" || r.Diagnostics[0].Line != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInvalidAndTrailingLabelSource(t *testing.T) {
	d := t.TempDir()
	s := "@\n@MAIN\n$\n$LABEL trailing\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 2 || r.Warnings != 1 || codes["ERA055"] != 2 || codes["ERA183"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEventModifierValidation(t *testing.T) {
	d := t.TempDir()
	s := "@NORMAL\n#PRI\n@EVENTFIRST\n#PRI\n#LATER\n@EVENTTRAIN\n#ONLY\n#SINGLE\n@EVENTSHOP\n#SINGLE\n#SINGLE\n@VALUE\n#FUNCTION\n#LATER\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA181" {
			count++
		}
	}
	if r.Errors != 0 || r.Warnings != 5 || count != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEventFunctionIgnoresLocalSize(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTFIRST\n#LOCALSIZE 1\n#LOCALSSIZE 1\nLOCAL:2 = 0\nLOCALS:2 = \"x\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA182" {
			count++
		}
		if diagnostic.Code == "ERA138" {
			t.Fatalf("ignored event-local size affected bounds: %+v", r.Diagnostics)
		}
	}
	if count != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEmptyEventLocalSizeIsStillAnError(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTFIRST\n#LOCALSIZE\n#LOCALSSIZE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 2 || r.Warnings != 0 || codes["ERA057"] != 2 || codes["ERA182"] != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDuplicateEventOnlyAcrossDefinitions(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTFIRST\n#ONLY\n@EVENTFIRST\n#ONLY\n[IF_PATCH]\n@EVENTFIRST\n#ONLY\n[ENDIF]\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA188" || r.Diagnostics[0].Line != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCallArgumentParsingDoesNotMatchCommandText(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nCALL A,1,2\n@A(ARG)\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA139" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExcludeDirectory(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "patch"), 0o755)

	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(testMainHeader), 0644)
	mustWriteFile(t, filepath.Join(d, "patch", "duplicate.erb"), []byte(testMainHeader), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Exclude: []string{"patch/**"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Files != 1 || r.Errors != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestProjectRootScansOnlyEngineERBDirectory(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "ERB"), 0o755)
	mustMkdir(t, filepath.Join(d, "patch-notes"), 0o755)

	mustWriteFile(t, filepath.Join(d, "ERB", testMainFile), []byte(testMainHeader), 0644)
	mustWriteFile(t, filepath.Join(d, "patch-notes", "readme.erb"), []byte("this is documentation\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Files != 1 || r.Errors != 0 {
		t.Fatalf("project root included files Emuera does not load: %+v", r)
	}
}

func TestFunctionArgumentsShadowVariableSize(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "ERB"), 0o755)
	mustMkdir(t, filepath.Join(d, "CSV"), 0o755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("ARG,1\nARGS,1\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "ERB", testMainFile), []byte(
		"@MAIN(ARG:0, ARG:1, ARGS:0, ARGS:1)\n"+
			"PRINTV ARG:1\n"+
			"PRINTS ARGS:1\n"+
			"PRINTV ARG:2\n",
	), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var indexes []Diagnostic
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA137" || diagnostic.Code == "ERA138" {
			indexes = append(indexes, diagnostic)
		}
	}
	if len(indexes) != 0 {
		t.Fatalf("index diagnostics = %+v", indexes)
	}
}

func TestLazyLoadingManifestResolvesDuplicateProvider(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n"), 0644)
	lazyDir := filepath.Join(d, "ERB", "dialog")
	mustMkdirAll(t, lazyDir, 0o755)

	mustWriteFile(t, filepath.Join(d, "ERB", testMainFile), []byte("@MAIN\nCALLF DIALOG\n"), 0644)
	mustWriteFile(t, filepath.Join(lazyDir, "old.erb"), []byte(testDialogHeader), 0644)
	mustWriteFile(t, filepath.Join(lazyDir, "selected.erb"), []byte("@DIALOG\n#FUNCTION\nRETURNF 1\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyConfigFile), []byte(testDialogBody), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyDataFile), []byte("DIALOG\tdialog\\selected.erb\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Files != 3 || r.Functions != 2 || r.Errors != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA209" {
		t.Fatalf("%+v", r)
	}
}

func TestShadowedDuplicateCallsDoNotCreateRecursion(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n"), 0644)
	lazyDir := filepath.Join(d, "ERB", "dialog")
	mustMkdirAll(t, lazyDir, 0o755)

	mustWriteFile(t, filepath.Join(d, "ERB", testMainFile), []byte("@B\nCALL A\n"), 0644)
	mustWriteFile(t, filepath.Join(lazyDir, "old.erb"), []byte("@A\nCALL B\n"), 0644)
	mustWriteFile(t, filepath.Join(lazyDir, "selected.erb"), []byte("@A\nRETURN\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyConfigFile), []byte(testDialogBody), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyDataFile), []byte("A\tdialog\\selected.erb\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA205" {
			t.Fatalf("shadowed call formed a recursion component: %+v", r.Diagnostics)
		}
	}
}

func TestIncompleteLazyLoadingMetadataDoesNotRejectDuplicates(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n"), 0644)
	lazyDir := filepath.Join(d, "ERB", "dialog")
	mustMkdirAll(t, lazyDir, 0o755)

	mustWriteFile(t, filepath.Join(lazyDir, "one.erb"), []byte(testDialogHeader), 0644)
	mustWriteFile(t, filepath.Join(lazyDir, "two.erb"), []byte(testDialogHeader), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyConfigFile), []byte(testDialogBody), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Files != 2 || r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA010" {
			t.Fatalf("Emuera permits duplicate function declarations: %+v", r.Diagnostics)
		}
	}
}

func TestLazyLoadingManifestValidatesProviderDeclaration(t *testing.T) {
	d := t.TempDir()
	lazyDir := filepath.Join(d, "ERB", "dialog")
	mustMkdirAll(t, lazyDir, 0o755)

	mustWriteFile(t, filepath.Join(lazyDir, "dialog.erb"), []byte("@OTHER\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyConfigFile), []byte(testDialogBody), 0644)
	mustWriteFile(t, filepath.Join(d, testLazyDataFile), []byte("DIALOG\tdialog\\dialog.erb\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA173" {
		t.Fatalf("%+v", r)
	}
}

func TestConstantCaseAndIndexedConstAssignment(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST VALUES,2 = 0,0\nSELECTCASE 2\nCASE 1\nCASE 2\nENDSELECT\nVALUES:0 = 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, d := range r.Diagnostics {
		seen[d.Code] = true
	}
	if !seen["ERA152"] || !seen["ERA134"] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSelectCaseRejectsKnownTypeMismatch(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS TEXT\n#DIM NUMBER\nSELECTCASE 1\nCASE \"one\"\nENDSELECT\nSELECTCASE \"x\"\nCASE 1\nENDSELECT\nSELECTCASE TEXT\nCASE IS == 1\nENDSELECT\nSELECTCASE NUMBER\nCASE \"a\" TO \"z\"\nENDSELECT\nSELECTCASE UNKNOWN\nCASE \"maybe\"\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA049" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 8, 11, 14}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSelectCaseRejectsStatementsBeforeFirstCase(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE 1\nPRINTL invalid\n$LABEL\nCASE 1\nPRINTL valid\nENDSELECT\nSELECTCASE 2\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA052" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSelectCaseDoesNotInferAmbiguousDuplicateReturnType(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE\n#FUNCTION\nRETURNF 1\n@VALUE\n#FUNCTIONS\nRETURNF \"x\"\n@MAIN\nSELECTCASE VALUE()\nCASE 1\nCASE \"x\"\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA049" || diagnostic.Code == "ERA154" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestSIFZeroMarksNextStatementUnreachable(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nSIF 0\nPRINTL skipped\nPRINTL reachable\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA217" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLiteralCallArgumentTypes(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCALL F,\"wrong\",2,1 + 2\n@F(ARG,ARGS,ARGS:1)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, d := range r.Diagnostics {
		if d.Code != "ERA154" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestRawTextAllowsArtPunctuation(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS AA,2\nAA:0 = ,ゝ\"´ (⌒\nPRINTL ,ゝ\"´ (⌒\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA155" || d.Code == "ERA159" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestLineContinuationIsParsedAsOneStatement(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n{\nCALL F(\n  @\"first\n  second\",\n  1)\n}\n@F(ARGS,ARG)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	lines, candidates := frontend.LogicalLines(testMainFile, s)
	if len(candidates) != 0 || len(lines) != 3 || lines[1].Line != 2 || lines[1].EndLine != 7 || !strings.Contains(lines[1].Text, "CALL F(") {
		t.Fatalf("logical continuation = %#v, diagnostics=%#v", lines, candidates)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA155" || d.Code == "ERA159" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestMalformedLineContinuation(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n}\n{\nPRINTL text\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, d := range r.Diagnostics {
		if d.Code != "ERA159" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestSTRDATAOpensDataBlock(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nSTRDATA VALUE\nDATA text\nENDDATA\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCaseIsAcceptsBinaryOperatorsWithoutWhitespace(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS >=1\nCASE IS & 4\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConditionalCompileAcceptsSpaceSyntaxInsideRuntimeBlock(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\n[IF DEBUG]\nCASE 1\n[ENDIF]\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConditionalAssignmentInvalidatesPrecomputedConstant(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_X\nUSER_X = 0\nIF FLAG:0\nUSER_X = 1\nENDIF\nIF USER_X\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	for _, d := range r.Diagnostics {
		if d.Code == "ERA200" && d.Line == 7 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
	control := strings.Replace(s, "USER_X = 1", "PRINTL noop", 1)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(control), 0644)
	r, err = Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	if !hasDiagnostic(r, "ERA200", 7) {
		t.Fatalf("unmodified value did not produce a condition diagnostic: %+v", r.Diagnostics)
	}
}

func TestLoopAbstractStateDoesNotProveTransientCondition(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_X\nUSER_X = 0\nDO\nUSER_X ++\nSIF USER_X > 19\nBREAK\nLOOP\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	for _, d := range r.Diagnostics {
		if d.Code == "ERA200" && d.Line >= 6 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestImplicitDefaultReturnPreventsConstantSummary(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE(ARG)\n#FUNCTION\nSIF ARG\nRETURNF 1\n@MAIN\nIF VALUE(0)\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	for _, d := range r.Diagnostics {
		if d.Code == "ERA200" && d.Line == 6 && strings.HasPrefix(d.Message, "condition is provably true") {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCommandsRequireOperands(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF\nENDIF\nFOR X,0\nNEXT\nCALL\n@VALUE\n#FUNCTION\nRETURNF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 2 || r.Warnings != 1 || r.Diagnostics[0].Code != "ERA184" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConstantCaseComparison(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nSELECTCASE 0\nCASE IS > 0\nCASE IS <= 0\nENDSELECT\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA152" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCaseComparisonRangesDriveOverlap(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS != 0\nPRINTL first\nCASE IS >= 1\nPRINTL second\nCASE IS < 0\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA133" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 7}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCaseComparisonThresholdPartitionsAreNotOverlapWarnings(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS > 170\nCASE IS > 84\nCASE IS < 2\nCASE IS < 5\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA133" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCaseComparisonReportsOnlyFullyShadowedThresholds(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS < 20\nPRINTL first\nCASE IS < 35\nPRINTL second\nCASE IS < 15\nPRINTL third\nENDSELECT\nSELECTCASE VALUE\nCASE IS > 2\nPRINTL fourth\nCASE IS > 7\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA133" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{7, 13}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCaseComparisonFullShadowUsesPriorIntervalUnion(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS < 0\nPRINTL negative\nCASE IS > 0\nPRINTL positive\nCASE IS != 0\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA133" && d.Line == 7 }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCaseComparisonDoesNotShadowDynamicSibling(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS != 0\nCASE IS >= 1, DYNAMIC\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA133" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCaseComparisonRangesRespectIntegerBoundaries(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE IS > 9223372036854775807\nCASE IS != 0\nCASE IS == 0\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var empty, overlap int
	for _, diagnostic := range r.Diagnostics {
		switch diagnostic.Code {
		case "ERA152":
			empty++
		case "ERA133":
			overlap++
		}
	}
	if empty != 1 || overlap != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInclusiveCaseRangesDriveOverlapAndCFG(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE 3\nCASE 1 TO 4\nPRINTL live\nCASE 3 TO 5\nPRINTL shadowed\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	seen133 := false
	seen200 := false
	for _, diagnostic := range r.Diagnostics {
		seen133 = seen133 || diagnostic.Code == "ERA133" && diagnostic.Line == 5
		seen200 = seen200 || diagnostic.Code == "ERA200" && diagnostic.Line == 6
		if diagnostic.Code == "ERA152" {
			t.Fatalf("inclusive range must match SELECTCASE 3: %+v", r.Diagnostics)
		}
	}
	if !seen133 || !seen200 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLiteralCaseOverlapSurvivesDynamicSibling(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE 1 TO 3, DYNAMIC_BOUND\nPRINTL first\nCASE 3\nPRINTL second\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA133" && d.Line == 5 }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDescendingCaseRangeIsEmpty(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSELECTCASE VALUE\nCASE 3 TO 1\nPRINTL dead\nCASEELSE\nPRINTL live\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	seen152 := false
	for _, diagnostic := range r.Diagnostics {
		seen152 = seen152 || diagnostic.Code == "ERA152" && diagnostic.Line == 3
		if diagnostic.Code == "ERA200" {
			t.Fatalf("generic dead-code diagnostic duplicated ERA152: %+v", r.Diagnostics)
		}
	}
	if !seen152 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDescendingCaseRangeKeepsMixedAndPartialPathsConservative(t *testing.T) {
	tests := []struct {
		name, source string
		want152      bool
		want200      bool
	}{
		{
			name:    "mixed valid clause",
			source:  "@MAIN\nSELECTCASE VALUE\nCASE 3 TO 1, 7\nPRINTL reachable\nENDSELECT\n",
			want152: true,
		},
		{
			name:    "partial restoration",
			source:  "@MAIN\nSELECTCASE VALUE\nCASE 3 TO 1\nRETURN\nPRINTL still dead\nCASEELSE\nPRINTL live\nENDSELECT\n",
			want152: true,
			want200: true,
		},
		{
			name:   "dynamic bounds",
			source: "@MAIN\nSELECTCASE VALUE\nCASE HIGH TO LOW\nPRINTL maybe\nENDSELECT\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			d := t.TempDir()
			mustWriteFile(t, filepath.Join(d, testMainFile), []byte(test.source), 0644)
			result, err := Analyze(d)
			if err != nil {
				t.Fatal(err)
			}
			seen152, seen200 := false, false
			for _, diagnostic := range result.Diagnostics {
				seen152 = seen152 || diagnostic.Code == "ERA152"
				seen200 = seen200 || diagnostic.Code == "ERA200"
			}
			if seen152 != test.want152 || seen200 != test.want200 {
				t.Fatalf("diagnostics = %+v", result.Diagnostics)
			}
		})
	}
}

func TestZeroCountLoop(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nREPEAT 0\nREND\nWHILE 0\nWEND\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 || !hasDiagnostic(r, "ERA157", 2) || !hasDiagnostic(r, "ERA157", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCallCycleAndCustomBuiltin(t *testing.T) {
	d := t.TempDir()
	s := "@A\nCALL B\n@B\nCALL A\n@MAIN\nCALL PROJECT_HOOK\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Builtins: map[string]bool{"PROJECT_HOOK": true}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA205" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestJumpCycleDoesNotReportRecursion(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@A\nJUMP B\n@B\nJUMP A\n"), 0644)
	r, err := Analyze(d)
	if err != nil || r.Infos != 0 {
		t.Fatalf(testValuesAndErrorFormat, r.Diagnostics, err)
	}
}

func TestMixedCallJumpCycleReportsRecursion(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@A\nCALL B\n@B\nJUMP A\n"), 0644)
	r, err := Analyze(d)
	if err != nil || r.Infos != 1 || r.Diagnostics[0].Code != "ERA205" {
		t.Fatalf(testValuesAndErrorFormat, r.Diagnostics, err)
	}
}

func TestResolvedTryCallCycleReportsRecursion(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@A\nTRYCALL B\n@B\nTRYCALL A\n"), 0644)
	r, err := Analyze(d)
	if err != nil || r.Infos != 1 || r.Diagnostics[0].Code != "ERA205" {
		t.Fatalf(testValuesAndErrorFormat, r.Diagnostics, err)
	}
}

func TestResolvedTryJumpCycleDoesNotReportRecursion(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@A\nTRYJUMP B\n@B\nTRYCJUMP A\nCATCH\nENDCATCH\n"), 0644)
	r, err := Analyze(d)
	if err != nil || r.Infos != 0 {
		t.Fatalf(testValuesAndErrorFormat, r.Diagnostics, err)
	}
}

func TestVariableNameCSVBounds(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0o755)

	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("CFLAG,100\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", "Cflag.csv"), []byte("100,TOO_FAR\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(testMainHeader), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA158" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEngineProfiles(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nCALL INPUTINT\nCALL MISSING\n"), 0644)
	standard, err := AnalyzeWithOptions(d, model.Config{World: "open"})
	if err != nil || standard.Errors != 0 {
		t.Fatalf(testValuesAndErrorFormat, standard, err)
	}
	defaultWorld, err := Analyze(d)
	if err != nil || defaultWorld.Errors != 2 {
		t.Fatalf(testValuesAndErrorFormat, defaultWorld, err)
	}
	closed, err := AnalyzeWithOptions(d, model.Config{World: "closed", Engine: "common"})
	if err != nil || closed.Errors != 2 ||
		closed.Diagnostics[0].Line != 2 || closed.Diagnostics[1].Line != 3 {
		t.Fatalf(testValuesAndErrorFormat, closed, err)
	}
	if _, err := AnalyzeWithOptions(d, model.Config{Engine: "unknown"}); err == nil {
		t.Fatal("expected engine error")
	}
	if _, err := AnalyzeWithOptions(d, model.Config{World: "unknown"}); err == nil {
		t.Fatal("expected world error")
	}
}

func TestAuditedTier2ErrorBoundaries(t *testing.T) {
	tests := []struct {
		code string
		bad  string
		good string
	}{
		{"ERA012", "@MAIN\n$SAME\n$SAME\n", "@ONE\n$SAME\n@TWO\n$SAME\n"},
		{"ERA020", "@MAIN\nELSE\n", "@MAIN\nIF 1\nELSE\nENDIF\n"},
		{"ERA021", "@MAIN\nIF 1\nELSE\nELSE\nENDIF\n", "@MAIN\nIF 1\nELSE\nENDIF\n"},
		{"ERA022", "@MAIN\nENDIF\n", "@MAIN\nIF 1\nENDIF\n"},
		{"ERA023", "@MAIN\nIF 1\n", "@MAIN\nIF 1\nENDIF\n"},
		{"ERA035", "@MAIN\nCONTINUE\n", "@MAIN\nWHILE 1\nCONTINUE\nWEND\n"},
		{"ERA037", "PRINTL prose\n", "@MAIN\nPRINTL source\n"},
		{"ERA050", "@BAD ARG\n", "@GOOD(ARG)\n"},
		{"ERA101", "@MAIN\nGOTO MISSING\n", "@MAIN\nGOTO FOUND\n$FOUND\n"},
		{"ERA102", "@VALUE\n#FUNCTION\nRETURNF COMMAND()\n@COMMAND\nRETURN\n", "@VALUE\n#FUNCTION\nRETURNF METHOD()\n@METHOD\n#FUNCTION\nRETURNF 0\n"},
		{"ERA155", "@MAIN\nCALL F(\"unterminated\n@F(ARGS)\n", "@MAIN\nCALL F(\"closed\")\n@F(ARGS)\n"},
		{"ERA156", "@MAIN\nBEGIN UNKNOWN\n", "@MAIN\nBEGIN TITLE\n"},
		{"ERA159", "@MAIN\nIF (1]\nENDIF\n", "@MAIN\nIF (1)\nENDIF\n"},
		{"ERA178", "@MAIN\n#DIMS USER_S\nUSER_S '= BARSTR(1, 1, 100)\n", "@MAIN\n#DIMS USER_S\nUSER_S '= BARSTR(1, 1, 99)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			analyze := func(source string) Result {
				t.Helper()
				d := t.TempDir()
				mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)

				result, err := Analyze(d)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			bad := analyze(tt.bad)
			if !slices.ContainsFunc(bad.Diagnostics, func(d Diagnostic) bool {
				return d.Code == tt.code
			}) {
				t.Fatalf("%s missing from bad case: %+v", tt.code, bad.Diagnostics)
			}
			if (tt.code == "ERA155" || tt.code == "ERA159") && bad.Errors != 1 {
				t.Fatalf("%s must be the only error: %+v", tt.code, bad.Diagnostics)
			}
			good := analyze(tt.good)
			assertNoUnexpectedErrors(t, good)
			if slices.ContainsFunc(good.Diagnostics, func(d Diagnostic) bool {
				return d.Code == tt.code
			}) {
				t.Fatalf("%s reported for adjacent valid case: %+v", tt.code, good.Diagnostics)
			}
		})
	}
}

func TestAuditedRuntimeContractsStaySilentForUnknownBounds(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM GLOBAL VALUES, 1\n"), 0644)

	source := "@MAIN(ARG)\n#DIM USER_N\nBAR 1, 1, ARG\nUSER_N = MATCH(VALUES, 1, ARG, ARG + 1)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)

	result, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA156" || diagnostic.Code == "ERA178" {
			t.Fatalf("unknown bound produced a contract error: %+v", result.Diagnostics)
		}
	}
	control := strings.Replace(source, "BAR 1, 1, ARG", "BAR 1, 1, 100", 1)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(control), 0644)
	result, err = Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA156", 3) {
		t.Fatalf("known invalid BAR length was not diagnosed: %+v", result.Diagnostics)
	}
}

func TestConstValuePropagation(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST USER_FLAG = 0\nIF USER_FLAG\nPRINTL dead\nENDIF\nSIF USER_FLAG\nPRINTL skipped\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 0 || r.Infos != 2 || r.Diagnostics[0].Code != "ERA218" || r.Diagnostics[1].Code != "ERA218" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}
