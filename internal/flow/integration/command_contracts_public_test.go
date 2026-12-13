package integration

import (
	"path/filepath"
	"slices"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestCharacterCommandArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
ADDCHARA
DELCHARA 1,,2
PICKUPCHARA 1,"wrong"
PICKUPCHARA -1
PICKUPCHARA TARGET
PICKUPCHARA 0
DELCHARA -1
DELCHARA 0,0
ADDCOPYCHARA -1
SWAPCHARA 1
SWAPCHARA -1,0
COPYCHARA 1,"wrong"
COPYCHARA 0,-1
ADDCOPYCHARA 1,2
DELCHARA 2147483647
PICKUPCHARA 2147483647
ADDCOPYCHARA 2147483647
SWAPCHARA 0,2147483647
COPYCHARA 2147483647,0
DELCHARA 2147483646
PICKUPCHARA 2147483646
ADDCOPYCHARA 2147483646
SWAPCHARA 0,2147483646
COPYCHARA 2147483646,0
`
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
	if want := []int{2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestReferenceAndTitleCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTFIRST\nADDDEFCHARA\n@SYSTEM_TITLE\nADDDEFCHARA\n@BAD(USER_A,USER_B)\n#DIM USER_A\n#DIM USER_B\nREF USER_A,USER_B\n@REFS(USER_A,USER_B,USER_C)\n#DIM REF USER_A\n#DIM USER_B\n#DIMS USER_C\nREF USER_A,USER_B\nREF USER_A,USER_B:0\nREFBYNAME USER_A,1\nREFBYNAME USER_A,\"USER_B\"\nREF USER_A,USER_C\nREF USER_A\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 8, 15, 17, 18}; !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{13, 14, 16, 17}; !slices.Equal(codes["ERA213"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Errors != 9 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDisabledReferenceCommandWithERHSource(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM VALUES, 2\n#DIMS TEXT\n"), 0644)
	s := "@MAIN\n#DIM REF NUMBER_REF, 0\n#DIMS REF STRING_REF\nREF NUMBER_REF, VALUES:0\nREF STRING_REF, TEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA213" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayMutationArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUES,3\n#DIMS TEXTS,3\n#DIM MATRIX,2,2\n#DIM CONST FIXED,2 = 1,2\nARRAYREMOVE VALUES,0\nARRAYREMOVE 1,0,1\nARRAYREMOVE FIXED,0,1\nARRAYREMOVE VALUES,\"bad\",1\nARRAYSHIFT VALUES,1\nARRAYSHIFT MATRIX,1,0\nARRAYSHIFT FIXED,1,0\nARRAYSHIFT VALUES,1,\"bad\"\nARRAYSHIFT TEXTS,1,0\nARRAYSHIFT VALUES,1,0,\"bad\"\nARRAYSHIFT VALUES,1,0,0,3\n"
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
	if want := []int{6, 7, 8, 9, 10, 11, 12, 13, 14, 15}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayMutationRuntimeBounds(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM CONST USER_GLOBAL_START = -1\n"), 0644)
	s := `@MAIN
#DIM VALUES,3
#DIM CONST LOCAL_COUNT = 3
ARRAYREMOVE VALUES,-1,1
ARRAYREMOVE VALUES,3,1
ARRAYREMOVE VALUES,0,-1
ARRAYREMOVE VALUES,4294967296,1
ARRAYREMOVE VALUES,4294967295,1
ARRAYSHIFT VALUES,1,0,-1,1
ARRAYSHIFT VALUES,1,0,3,1
ARRAYSHIFT VALUES,1,0,0,-1
ARRAYSHIFT VALUES,1,0,4294967296,1
ARRAYSORT VALUES,FORWARD,-1,1
ARRAYSORT VALUES,FORWARD,3,1
ARRAYSORT VALUES,FORWARD,1,3
ARRAYSORT VALUES,FORWARD,0,-1
ARRAYSORT VALUES,FORWARD,4294967296,1
ARRAYREMOVE VALUES,USER_GLOBAL_START,1
ARRAYSORT VALUES,FORWARD,1,LOCAL_COUNT
ARRAYREMOVE VALUES,3,0
ARRAYSHIFT VALUES,0,0,-1,-1
ARRAYSHIFT VALUES,1,0,3,0
ARRAYSORT VALUES,FORWARD,3,0
@SHADOW(USER_LOCAL_START)
#DIM USER_LOCAL_START
ARRAYREMOVE VALUES,USER_LOCAL_START,1
`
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
	if want := []int{4, 5, 8, 9, 10, 11, 13, 14, 15, 16, 18, 19}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSaveCharaAndSaveVarArgumentContracts(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM GLOBAL GLOBAL_VALUE, 2\n"), 0644)
	s := "@MAIN\n#DIM LOCAL_VALUE\nSAVECHARA \"file\",\"description\"\nSAVECHARA 1,\"description\",0\nSAVECHARA \"file\",\"description\",-1\nSAVECHARA \"file\",\"description\",0,0\nSAVECHARA \"\",\"description\",0\nSAVECHARA \"bad/name\",\"description\",0\nSAVECHARA \"literal\\\\name\",\"description\",0\nSAVECHARA RESULTS,\"description\",0\nSAVEVAR \"file\",\"description\"\nSAVEVAR 1,\"description\",GLOBAL_VALUE\nSAVEVAR \"file\",\"description\",1\nSAVEVAR \"file\",\"description\",LOCAL_VALUE\nSAVEVAR \"file\",\"description\",GLOBAL_VALUE,GLOBAL_VALUE:1\nSAVEVAR \"file\",\"description\",GLOBAL_VALUE\n"
	s += "SAVECHARA \"file\",\"description\",2147483647\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 17}; r.Errors != len(want)+1 || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{16}; !slices.Equal(codes["ERA213"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{15}; r.Warnings != len(want) || !slices.Equal(codes["ERA187"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSaveDataRuntimeBounds(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
SAVEDATA -1, "description"
SAVEDATA 2147483648, "description"
SAVEDATA 0, "description"
SAVEDATA 2147483647, "description"
SAVEDATA 0, "line\nbreak"
SAVEDATA 0, "literal\\ntext"
`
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
	if want := []int{2, 3, 6}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLoadDataRuntimeBounds(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nLOADDATA -1\nLOADDATA 2147483648\nLOADDATA 0\nLOADDATA 2147483647\n"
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

func TestCheckAndDeleteDataRuntimeBounds(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\nUSER_N = CHKDATA(-1)\nUSER_N = CHKDATA(2147483648)\nDELDATA -1\nDELDATA 2147483648\nUSER_N = CHKDATA(0)\nUSER_N = CHKDATA(2147483647)\nDELDATA 0\nDELDATA 2147483647\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" || diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5, 6}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLiteralSoundVolumeClamping(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSETSOUNDVOLUME -1\nSETBGMVOLUME 101\nSETSOUNDVOLUME 0\nSETBGMVOLUME 100\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA193" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestUnimplementedLoadVar(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nLOADVAR \"file\"\nLOADVAR \"file\", \"ignored\"\nLOADVAR 1\nLOADVAR\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 3}; !slices.Equal(codes["ERA213"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{4, 5}; !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{3}; !slices.Equal(codes["ERA192"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Errors != 4 || r.Warnings != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSaveVarRequiresKnownUniqueTargets(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "a.erh"), []byte("#DIM GLOBAL DUPLICATE\n#DIM ORDINARY\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "b.erh"), []byte("#DIM GLOBAL DUPLICATE\n"), 0644)
	s := "@MAIN\nSAVEVAR \"file\", \"description\", UNKNOWN\nSAVEVAR \"file\", \"description\", DUPLICATE\nSAVEVAR \"file\", \"description\", ORDINARY\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var unsupported []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA213" {
			unsupported = append(unsupported, diagnostic.Line)
		}
	}
	if !slices.Equal(unsupported, []int{4}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayCopyGlobalTypesAndRanks(t *testing.T) {
	d := t.TempDir()
	header := "#DIM GLOBAL NUMBERS, 2\n#DIMS GLOBAL TEXTS, 2\n#DIM GLOBAL MATRIX, 2, 2\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nARRAYCOPY \"NUMBERS\", \"TEXTS\"\nARRAYCOPY \"NUMBERS\", \"MATRIX\"\nARRAYCOPY \"NUMBERS\", \"NUMBERS\"\n"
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

func TestNamedGlobalMethodTypes(t *testing.T) {
	d := t.TempDir()
	header := "#DIM GLOBAL NUMBER\n#DIMS GLOBAL TEXT\n#DIM GLOBAL ARRAY,3\n#DIM GLOBAL CUBE,2,2,2\n#DIM CONST FIXED = 1\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\n#DIM USER_N\nIF GETVAR(\"TEXT\")\nENDIF\nIF GETVARS(\"NUMBER\") == \"\"\nENDIF\nUSER_N = SETVAR(\"TEXT\", 1)\nUSER_N = SETVAR(\"NUMBER\", \"bad\")\nUSER_N = SETVAR(\"FIXED\", 1)\nUSER_N = VARSETEX(\"TEXT\", 1)\nUSER_N = VARSETEX(\"NUMBER\", \"bad\")\nUSER_N = VARSETEX(\"FIXED\", 1)\nUSER_N = VARSETEX(\"ARRAY\", 0, 0, -1)\nUSER_N = VARSETEX(\"ARRAY\", 0, 0, 0, 4)\nUSER_N = VARSETEX(\"ARRAY\", 0, 0, 4, 5)\nUSER_N = VARSETEX(\"ARRAY\", 0, 0, 4, 4)\nUSER_N = VARSETEX(\"ARRAY\", 0, 0, -1, -2)\nUSER_N = VARSETEX(\"CUBE\", 0, 0, -1)\nUSER_N = VARSETEX(\"CUBE\", 0, 0, -1, 1)\nUSER_N = GETVAR(\"NUMBER\")\nUSER_N = SETVAR(\"NUMBER\", 1)\nUSER_N = VARSETEX(\"NUMBER\", 1)\n"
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
	if want := []int{3, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 19}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDirectGlobalCommandContracts(t *testing.T) {
	d := t.TempDir()
	header := "#DIM GLOBAL NUMBERS, 2\n#DIMS GLOBAL TEXT, 2\n#DIM GLOBAL MATRIX, 2, 2\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nSAVENOS TEXT\nARRAYSORT MATRIX\nFOR TEXT, 0, 1\nNEXT\nPOWER TEXT, 1, 2\nTIMES TEXT, 1.0\nSPLIT \"x\", \",\", NUMBERS\nVARSET TEXT, 1\nSETBIT TEXT, 0\nSWAP NUMBERS, TEXT\nVARSET NUMBERS, TEXT\nARRAYSHIFT TEXT, 0, NUMBERS\nSAVENOS NUMBERS\nARRAYSORT NUMBERS\nSWAP NUMBERS, NUMBERS\n"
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
	if want := []int{2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGlobalArrayIndexBounds(t *testing.T) {
	d := t.TempDir()
	header := "#DIM GLOBAL NUMBERS, 2\n#DIM GLOBAL MATRIX, 2, 2\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nNUMBERS:2 = 0\nMATRIX:0:2 = 0\nNUMBERS:1 = 0\nFOR I, 0, 3\nNUMBERS:I = 0\nNEXT\nFOR I, 0, 3\nIF UNKNOWN\nNUMBERS:I = 0\nENDIF\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 3}; !slices.Equal(codes["ERA138"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{6}; !slices.Equal(codes["ERA164"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGlobalAssignmentTypes(t *testing.T) {
	d := t.TempDir()
	header := testGlobalDeclarations
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nNUMBER = \"bad\"\nTEXT '= 1\nNUMBER = TEXT\nTEXT '= NUMBER\nNUMBER = 1\nTEXT '= \"ok\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA148" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestERHUserVariableDeclarations(t *testing.T) {
	d := t.TempDir()
	header := "#DIM NUMBER\n#DIMS TEXT\n#DIM SAVEDATA NUMBERS, 2\n#DIM CONST USER_LIMIT = 1\n#DIM CHARADATA CHARACTER, 2\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@F(USER_ARG)\n#FUNCTION\n#DIM USER_ARG\nRETURNF USER_ARG\n@MAIN\nNUMBER = \"bad\"\nTEXT '= 1\nNUMBERS:2 = 0\nVARSET USER_LIMIT, 2\nNUMBER = F(TEXT)\nCHARACTER = \"unknown\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{6, 7}; !slices.Equal(codes["ERA148"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{8}; !slices.Equal(codes["ERA138"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{9}; !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{10}; !slices.Equal(codes["ERA154"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Errors != 1 || r.Warnings != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAmbiguousERHDeclarationsAreNotInferred(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "a.erh"), []byte("#DIM VALUE\n#DIM CHARADATA CHARACTER, 2\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "b.erh"), []byte("#DIMS VALUE\n"), 0644)
	s := "@MAIN\nVALUE = \"unknown\"\nCHARACTER = \"unknown\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		switch diagnostic.Code {
		case "ERA138", "ERA148", "ERA149", "ERA154", "ERA156", "ERA164", "ERA178":
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestERHConstMutations(t *testing.T) {
	d := t.TempDir()
	header := "#DIM CONST FIXED, 2 = 0, 0\n#DIMS CONST TEXT = \"x\"\n#DIM VALUE\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nFIXED = 1\nFIXED:0 += 1\n++FIXED:0\nFIXED:0--\nTEXT '= \"y\"\nVALUE = 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA134" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5, 6}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestERHNumericConstBounds(t *testing.T) {
	d := t.TempDir()
	header := "#DIM CONST USER_LIMIT = 1 + 1\n#DIM VALUES, 2\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nVALUES:USER_LIMIT = 0\nFOR I, 0, USER_LIMIT + 1\nVALUES:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2}; !slices.Equal(codes["ERA138"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{4}; !slices.Equal(codes["ERA164"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLocalDeclarationsShadowERHConsts(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(testConstLimitDeclaration), 0644)
	s := "@PARAM(LIMIT)\n#DIM LIMIT\nSIF LIMIT\nPRINTL maybe\n@LOCAL\n#DIM LIMIT\nSIF LIMIT\nPRINTL maybe\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA153" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestDuplicateERHConstsAreNotFolded(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "a.erh"), []byte(testConstLimitDeclaration), 0644)
	mustWriteFile(t, filepath.Join(d, "b.erh"), []byte(testConstLimitDeclaration), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nSIF LIMIT\nPRINTL maybe\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA153" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestERHConstsDriveCFGWithoutCrossingParameters(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM CONST USER_FLAG = 0\n"), 0644)
	s := "@DEAD\nIF USER_FLAG\nPRINTL dead\nENDIF\n@SHADOW(ARG)\nIF ARG\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA218" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGlobalReturnAndCaseTypes(t *testing.T) {
	d := t.TempDir()
	header := testGlobalDeclarations
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@NUMERIC\n#FUNCTION\nRETURNF TEXT\n@STRING\n#FUNCTIONS\nRETURNF NUMBER\n@MAIN\nSELECTCASE TEXT\nCASE NUMBER\nENDSELECT\nSELECTCASE NUMBER\nCASE TEXT\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{3, 6}; !slices.Equal(codes["ERA149"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{9, 12}; !slices.Equal(codes["ERA049"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Errors != 2 || r.Warnings != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGlobalCallAndBuiltinArgumentTypes(t *testing.T) {
	d := t.TempDir()
	header := "#DIM GLOBAL NUMBER\n#DIMS GLOBAL TEXT\n#DIM GLOBAL NUMBERS, 2\n#DIMS GLOBAL TEXTS, 2\n#DIM GLOBAL MATRIX, 2, 2\n"
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@F(USER_ARG)\n#FUNCTION\n#DIM USER_ARG\nRETURNF USER_ARG\n@MAIN\n#DIM USER_N\nUSER_N = F(TEXT)\nUSER_N = SUMARRAY(TEXTS)\nUSER_N = FINDELEMENT(MATRIX, 1)\nUSER_N = F(NUMBER)\nUSER_N = SUMARRAY(NUMBERS)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{7}; !slices.Equal(codes["ERA154"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{8, 9}; !slices.Equal(codes["ERA178"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Errors != 2 || r.Warnings != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGlobalExpressionCertainty(t *testing.T) {
	d := t.TempDir()
	header := testGlobalDeclarations
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte(header), 0644)
	s := "@MAIN\nNUMBER = CHKVARDATA(\"save\")\nTEXT = CHKVARDATA(\"save\")\nNUMBER == 1\nTEXT = 1 < 2 < 3\nNUMBER = 1 < 2 < 3\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2}; !slices.Equal(codes["ERA213"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{4}; !slices.Equal(codes["ERA211"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{6}; !slices.Equal(codes["ERA197"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Errors != 1 || r.Warnings != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInvalidLiteralReferencePaths(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\n#DIMS USER_S\nUSER_N = EXISTFILE(\"../outside.txt\")\nUSER_N = ENUMFILES(\"C:/absolute\")\nIF LOADTEXT(\"/absolute.txt\") == \"\"\nENDIF\nUSER_N = SAVETEXT(\"text\", \"dir/../file.txt\")\nUSER_N = EXISTFILE(\"dir/file.txt\")\nUSER_N = ENUMFILES(\"csv\")\nUSER_S = LOADTEXT(\"file.txt\")\nUSER_N = SAVETEXT(\"text\", \"file.txt\")\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA214" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5, 6, 8}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDisabledReferenceMethods(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF CHKVARDATA(\"save\")\nENDIF\nSIF FIND_VARDATA(\"*\")\nPRINTL found\nIF TR_CSTR(0)\nENDIF\nIF CHKGLOBALDATA()\nENDIF\nIF GROTATE(0, 90)\nENDIF\nIF CBGREMOVEMAPB()\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA213" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 4, 6, 8, 10, 12}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDisabledReferenceMethodOverrides(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF CHKVARDATA(\"save\")\nENDIF\nSIF FIND_VARDATA(\"*\")\nPRINTL found\nIF CHKGLOBALDATA()\nENDIF\nIF GROTATE(0, 90)\nENDIF\nIF CBGREMOVEMAPB()\nENDIF\n@CHKVARDATA(ARGS)\n#FUNCTION\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Builtins: map[string]bool{
		"FIND_VARDATA": true, "CHKGLOBALDATA": true, "GROTATE": true, "CBGREMOVEMAPB": true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA213" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestDisabledReferenceCommands(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nFONTUNICODE\nHTML_CLEAR\nHTML_PRINTSL <b>line</b>\nINPUTMOUSE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA213" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDisabledReferenceCommandOverrides(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nFONTUNICODE\nHTML_CLEAR\nHTML_PRINTSL <b>line</b>\nINPUTMOUSE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Builtins: map[string]bool{
		"FONTUNICODE": true, "HTML_CLEAR": true, "HTML_PRINTSL": true, "INPUTMOUSE": true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA213" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCallEventCannotRunInsideEvent(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTFIRST\nCALLEVENT EVENTSHOP\nCALL HELPER\nIF 0\nCALL DEAD_HELPER\nENDIF\n@HELPER\nCALL NEXT_HELPER\n@NEXT_HELPER\nCALLEVENT EVENTSHOP\n@DEAD_HELPER\nCALLEVENT EVENTSHOP\n@UNRELATED\nCALLEVENT EVENTSHOP\n"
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
	if want := []int{2, 10}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConstantExpressionDimensionsAndUnknownBounds(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("#DIM CONST SIZE = 2\n"), 0644)
	s := "@MAIN\n\n#LOCALSIZE 1 + 2\n#DIM TABLE, SIZE + 1\n#DIM UNKNOWN, PROJECT_SIZE\n#LOCALSSIZE 2147483647\nLOCAL:3 = 0\nTABLE:3 = 0\nUNKNOWN:10 = 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		lines[diagnostic.Code] = append(lines[diagnostic.Code], diagnostic.Line)
	}
	if !slices.Equal(lines["ERA138"], []int{7, 8}) || !slices.Equal(lines["ERA151"], []int{6}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRefArgumentsRequireArrayVariables(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM ARRAY\nCALL REF\nCALL REF, 1 + 2\nCALL REF, ARRAY\nVALUE = METHOD()\n@REF(TABLE)\n#DIM REF TABLE\n@METHOD(TABLE)\n#DIM REF TABLE\n#FUNCTION\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	lines := []int{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA172" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 6}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRefArgumentsMatchLocalDeclarationType(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM ONE,2\n#DIM CONST FIXED = 1\nCALL RANK,ONE\nCALL TEXT,ONE\nCALL CONST,FIXED\n@RANK(TABLE)\n#DIM REF TABLE,0,0\n@TEXT(TABLE)\n#DIMS REF TABLE\n@CONST(TABLE)\n#DIM REF TABLE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA172" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5, 6}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRequiredFunctionArgumentsCannotBeOmitted(t *testing.T) {
	d := t.TempDir()
	s := "@TARGET(FLAG:1, ARG, USER_PRIVATE)\n#DIM USER_PRIVATE\n@METHOD(FLAG:1)\n#FUNCTION\nRETURNF 0\n@MAIN\nCALL TARGET\nVALUE = METHOD()\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA174" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{7, 8}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFunctionArgumentOmissionCompatibilityOption(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("\ufeffユーザー関数の全ての引数の省略を許可する:YES\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@TARGET(FLAG:1)\n@MAIN\nCALL TARGET\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA174" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestDuplicateFunctionArguments(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@TARGET(ARG, ARG:0)\n@LEGACY, ARG, ARG:0\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 || r.Diagnostics[0].Code != "ERA175" || r.Diagnostics[1].Code != "ERA175" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInvalidFunctionArgumentDefaults(t *testing.T) {
	d := t.TempDir()
	s := "@GLOBAL(FLAG:1 = 0)\n@REF(TABLE = 0)\n#DIM REF TABLE\n@TYPE(NUM = \"bad\", TEXT = 1 + 2)\n#DIM NUM\n#DIMS TEXT\n@EMPTY(ARG,,ARGS)\n@CONST(VALUE)\n#DIM CONST VALUE = 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA176" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{1, 2, 4, 7, 8}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFunctionArgumentsMustBeAssignableVariables(t *testing.T) {
	d := t.TempDir()
	s := "@BAD(1, \"text\", ARG + 1, METHOD())\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA176" {
			count++
		}
	}
	if r.Errors != 4 || count != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestValidFunctionArgumentDefaults(t *testing.T) {
	d := t.TempDir()
	s := "@OK(ARG = 1, ARGS = \"ok\", NUM = 1, TEXT = \"ok\", ARG:1 = ABS(-1), ARGS:1 = UNICODE(65))\n#DIM NUM\n#DIMS TEXT\n@TRAILING(ARG,)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA176" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestFunctionArgumentDefaultCannotCallUserFunction(t *testing.T) {
	d := t.TempDir()
	s := "@TARGET0(ARG = VALUE())\n@TARGET1(ARG = MISSING())\n@TARGET2(ARG = RAND(1))\n@TARGET3(ARG = ABS(RAND(1)))\n@TARGET4(ARG = ABS(1))\n@VALUE\n#FUNCTION\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA176" && diagnostic.Line >= 1 && diagnostic.Line <= 4 {
			count++
		}
	}
	if count != 4 || r.Errors != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestOpenWorldSuppressesUnknownExpressionFunction(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#DIM VALUE\nVALUE = ABS(-1)\nVALUE = MISSING()\n"), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA177" {
			t.Fatalf("open world cannot exclude project engine methods: %+v", r.Diagnostics)
		}
	}
}

func TestClosedWorldKeepsBuiltinExpressionFunctions(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#DIM VALUE\nVALUE = ABS(-1)\nVALUE = MISSING()\n"), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA177" || r.Diagnostics[0].Line != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinExpressionMethodContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\nUSER_N = ABS()\nUSER_N = GETBIT(1, 64)\nUSER_N = INRANGE(1, 2)\nUSER_N = MAX()\nUSER_N = RAND(0)\nUSER_N = STRCOUNT(\"aa\", 1)\nUSER_N = TOINT(1)\nIF TOSTR(1) == \"1\"\nENDIF\nIF TOSTR(\"bad\") == \"\"\nENDIF\n"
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
	if want := []int{3, 4, 5, 6, 7, 8, 9, 12}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEngineSelectionControlsExtensionMethods(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#DIM USER_N\nUSER_N = MAP_CREATE()\n"), 0o600)

	for _, test := range []struct {
		name    string
		options model.Config
		code    string
	}{
		{"common", model.Config{}, ""},
		{testEngineEM, model.Config{Engine: testEngineEM}, "ERA178"},
		{"emuera-1824-open", model.Config{Engine: testEngine1824}, "ERA213"},
		{"emuera-1824-closed", model.Config{Engine: testEngine1824, World: "closed"}, "ERA213"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, err := AnalyzeWithOptions(d, test.options)
			if err != nil {
				t.Fatal(err)
			}
			if test.code == "" {
				if len(r.Diagnostics) != 0 {
					t.Fatalf("%+v", r.Diagnostics)
				}
				return
			}
			if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != test.code {
				t.Fatalf("%+v", r.Diagnostics)
			}
		})
	}
}

func TestEngineSelectionDisablesAbstractBuiltinFacts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
MAP_RELEASE "m"
IF RESULT != 1
ENDIF
IF MAP_EXIST("m") > 1
ENDIF
IF WRAP() != 1
ENDIF
@WRAP
#FUNCTION
RETURNF MAP_RELEASE("m")
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o600)

	common, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var commonLines []int
	for _, diagnostic := range common.Diagnostics {
		if diagnostic.Code == "ERA200" {
			commonLines = append(commonLines, diagnostic.Line)
		}
	}
	if want := []int{}; !slices.Equal(commonLines, want) {
		t.Fatalf("common: %+v", common.Diagnostics)
	}
	old, err := AnalyzeWithOptions(d, model.Config{Engine: testEngine1824})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range old.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("emuera-1824: %+v", old.Diagnostics)
		}
	}
}

func TestBuiltinCountOnlyMethodContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\nUSER_N = FINDELEMENT(1)\nUSER_N = SUMARRAY()\nUSER_N = GDRAWG(1, 2)\nUSER_N = GCLEAR(1, 2, 3)\nUSER_N = SPRITECREATE(\"x\", 1, 2)\nUSER_N = GDRAWSPRITE(1, \"x\", 0)\nUSER_N = FINDELEMENT(A, 1, , , 1)\nUSER_N = GCLEAR(1, 0)\nUSER_N = SPRITECREATE(\"x\", 1, 0, 0, 1, 1)\nUSER_N = GDRAWSPRITE(1, \"x\", 0, 0)\n"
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
	if want := []int{3, 4, 5, 6, 7, 8}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExtendedBuiltinExpressionMethodContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\nUSER_N = STRLENS(1)\nUSER_N = SUBSTRING()\nUSER_N = STRFIND(\"a\")\nUSER_N = POWER(2)\nUSER_N = SQRT(-1)\nUSER_N = LOG(0)\nUSER_N = UNICODE(65536)\nUSER_N = CONVERT(1, 3)\nUSER_N = ENCODETOUNI(\"x\", -1)\nUSER_N = CHARATU(\"x\", \"bad\")\nUSER_N = TOUPPER()\nUSER_N = ESCAPE(1)\nUSER_N = SUBSTRING(\"a\",,)\nUSER_N = ENCODETOUNI(\"x\",)\n"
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
	if want := []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFixedBuiltinExpressionMethodContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\nUSER_N = CLIENTWIDTH(1)\nUSER_N = EXISTFILE(1)\nUSER_N = COLOR_FROMRGB(1, 2)\nUSER_N = GETKEY(\"x\")\nUSER_N = HTML_SUBSTRING(\"x\", \"bad\")\nUSER_N = SPRITEWIDTH(1)\nUSER_N = GWIDTH()\nUSER_N = GETFONT(1)\nUSER_N = CBGCLEARBUTTON(1)\nUSER_N = CLIENTWIDTH()\n"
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
	if want := []int{3, 4, 5, 6, 7, 8, 9, 10, 11}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFixedBuiltinExpressionMethodRanges(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_N\nUSER_N = COLOR_FROMRGB(0, 256, 0)\nUSER_N = GCREATE(0, 0, 1)\nUSER_N = SPRITEANIMECREATE(\"x\", 1, 8193)\nUSER_N = SETANIMETIMER(32768)\nUSER_N = GCREATE(-1, 1, 1)\nUSER_N = RAND(-1, 9223372036854775807)\nUSER_N = GDISPOSE(-1)\nUSER_N = GDRAWG(0,-1,0,0,1,1,0,0,1,1)\nUSER_N = COLOR_FROMRGB(0, 255, 0)\nUSER_N = GCREATE(0, 1, 8192)\nUSER_N = SETANIMETIMER(32767)\nUSER_N = RAND(-1, 9223372036854775806)\nUSER_N = GDISPOSE(0)\nUSER_N = GDRAWG(0,1,0,0,1,1,0,0,1,1)\n"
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
	if want := []int{3, 6, 7, 8, 9}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinGraphicsRuntimeRanges(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
USER_N = GCLEAR(0, -1)
USER_N = GCLEAR(0, 4294967296)
USER_N = GSETCOLOR(0, 0, 2147483648, 0)
USER_N = GFILLRECTANGLE(0, 0, 0, 0, 1)
USER_N = SPRITECREATE("x", 0, 0, 0, 0, 1)
USER_N = GDRAWSPRITE(0, "x", 0, 0, 0, 1)
USER_N = CBGSETG(0, 0, 0, 0)
USER_N = CBGSETBUTTONSPRITE(1, "a", "b", 0, 0, 0)
USER_N = CBGSETBUTTONSPRITE(16777216, "a", "b", 0, 0, 0)
USER_N = GCLEAR(0, 4294967295)
USER_N = GSETCOLOR(0, 0, 2147483647, -2147483648)
USER_N = GFILLRECTANGLE(0, 0, 0, -1, 1)
USER_N = SPRITECREATE("x", 0, 0, 0, -1, 1)
USER_N = GDRAWSPRITE(0, "x", 0, 0, -1, 1)
USER_N = CBGSETG(0, 0, 0, 1)
USER_N = GCLEAR(USER_N, -1)
USER_N = GCLEAR(-1, -1)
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
	if want := []int{3, 4, 10, 19}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinColorMatrixBoundsRemainStateConditional(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
#DIM M4,4,5
#DIM M5,5,5
#DIM M6,6,6,6
#DIM CONST OFFSET = 2
GDRAWG 0,1,0,0,1,1,0,0,1,1,M4
GDRAWSPRITE 0,"s",0,0,1,1,M6:0:OFFSET:0
GDRAWSPRITE 0,"s",0,0,1,1,M6:6:0:0
GDRAWG 0,1,0,0,1,1,0,0,1,1,M5
GDRAWSPRITE 0,"s",0,0,1,1,M6:0:1:1
GDRAWSPRITE 0,"s",0,0,1,1,M6:0:USER_N:0
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinRuntimeRangesUseScopedConstants(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM CONST USER_BAD_BIT = 64\n#DIM CONST ZERO = 0\n#DIM CONST BAD_MAX = 1\n"), 0644)
	s := `@MAIN
#DIM USER_N
#DIM CONST BAD_COLOR = 256
USER_N = GETBIT(0, USER_BAD_BIT)
USER_N = RAND(BAD_MAX, BAD_MAX)
USER_N = CBGSETG(0, 0, 0, ZERO)
USER_N = COLOR_FROMRGB(0, BAD_COLOR, 0)
GCREATE 0, ZERO, 1
@SHADOW(USER_LOCAL_BAD_BIT)
#DIM USER_LOCAL_BAD_BIT
#DIM USER_N
USER_N = GETBIT(0, USER_LOCAL_BAD_BIT)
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
	if want := []int{4, 5, 7}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestUnicodeControlCharacterWarning(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nUNICODE 0\nUNICODE 9\nUNICODE 30\nUNICODE 127\nUNICODE 10\nUNICODE 13\nUNICODE 31\nUNICODE 160\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA196" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestContinuousComparisonWarning(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
IF A < B < C
ENDIF
IF A < (B + 1) <= C
ENDIF
IF (A < B) == C
ENDIF
IF A < B && B < C
ENDIF
IF F(A < B, B < C)
ENDIF
PRINT A < B < C
USER_S += @"<button>＜＜</button>"
AA:0 = -[<※>]-
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA197" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 4}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestImplicitArgumentVariableWarning(t *testing.T) {
	d := t.TempDir()
	s := `@NOARGS
PRINTV ARG:0
PRINTV ARG:1
PRINTS ARGS:0
@WITHARGS(ARG:0, ARGS:0)
PRINTV ARG:0
PRINTS ARGS:0
@EVENTFIRST
PRINTV ARG:0
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA199" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 4, 9}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDoubleEqualAssignmentWarning(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_X
USER_X == 1
USER_X:0 == 2
IF USER_X == 1
ENDIF
USER_X = USER_X == 1
UNKNOWN == 1
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA211" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinConstantRuntimeFailures(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
#DIMS USER_S, 1
USER_N = ABS(-9223372036854775808)
USER_N = POWER(0, -1)
USER_N = EXPONENT(44)
USER_N = COLOR_FROMNAME("Transparent")
GETLINESTR ""
GETCONFIG ""
STRJOIN USER_S, , , -1
HTML_GETPRINTEDSTR -1
USER_N = UNICODEBYTE("")
USER_N = ABS(-9223372036854775807)
USER_N = POWER(2, 10)
USER_N = EXPONENT(43)
USER_N = COLOR_FROMNAME("unknown")
GETLINESTR "x"
GETCONFIG "x"
STRJOIN USER_S, , , 0
HTML_GETPRINTEDSTR 0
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
	if want := []int{4, 5, 6, 7, 8, 9, 10, 11, 12}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMalformedLiteralRegexes(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
#DIMS USER_S, 2
USER_N = REGEXPMATCH("x", "[")
USER_N = STRCOUNT("x", "abc\\")
USER_S '= REPLACE("x", "[", "y")
USER_S '= REPLACE("x", "[", "y", 2)
USER_N = FINDELEMENT(USER_S, "[")
USER_N = FINDLASTELEMENT(USER_S, "ok")
USER_N = REGEXPMATCH("x", "(x")
USER_N = STRCOUNT("x", "x)")
USER_N = STRCOUNT("(", "[(]")
USER_N = STRCOUNT("(", "\\(")
USER_N = STRCOUNT("x", "(?x)#(\nx")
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
	if want := []int{4, 5, 6, 8, 10, 11}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBeginKeywords(t *testing.T) {
	d := t.TempDir()
	s := "@BAD\nBEGIN UNKNOWN\n@LOWER\nFORCE_BEGIN title\n@GOOD\nBEGIN SHOP\n"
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

func TestDrawLineFormRequiresSource(t *testing.T) {
	d := t.TempDir()
	s := "@EMPTY\nDRAWLINEFORM\n@VALUE\nDRAWLINEFORM -\n"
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

func TestBuiltinBarStrRanges(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIMS USER_S
BARSTR 1, 0, 1
BARSTR 1, 1, 0
BARSTR 1, 1, 100
BARSTR 1, 1, 99
USER_S '= BARSTR(1, 0, 1)
USER_S '= BARSTR(1, 1, 99)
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
	if want := []int{3, 4, 5, 7}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinLiteralVariableNames(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM TABLE,2,3\n"), 0644)
	s := `@MAIN
#DIM USER_N
USER_N = VARSIZE("")
USER_N = VARSIZE("A:B")
USER_N = GETNUMB("A B", "x")
USER_N = GETNUMB("A\nB", "x")
USER_N = VARSIZE("TABLE", -1)
USER_N = VARSIZE("TABLE", 3)
USER_N = VARSIZE("UNKNOWN")
USER_N = GETNUMB("UNKNOWN", "x")
USER_N = VARSIZE("TABLE", 0)
USER_N = VARSIZE("TABLE", 1)
USER_N = VARSIZE("TABLE", 2)
USER_N = VARSIZE("TABLE", 4294967296)
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5, 6, 7, 8, 13}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEncodeToUniLiteralPosition(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM CONST BAD = -1\n"), 0644)
	s := `@MAIN
#DIM USER_N
#DIMS USER_S
USER_N = ENCODETOUNI("x", -1)
USER_N = ENCODETOUNI("x", 1)
USER_N = ENCODETOUNI("😀", 1)
USER_N = ENCODETOUNI("x", BAD)
USER_N = ENCODETOUNI("", -1)
USER_N = ENCODETOUNI(USER_S, -1)
USER_N = ENCODETOUNI("😀", 0)
USER_N = ENCODETOUNI("")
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
	if want := []int{4, 5, 6, 7}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinMethodCommandFormContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
GCREATE 0,0,1
COLOR_FROMRGB 0,256,0
CLIENTWIDTH 1
GCREATE 0,1,1
COLOR_FROMRGB 0,255,0
CLIENTWIDTH
GETTIME
DT_ROW_ADD "db","name","alice",
{
DT_ROW_ADD "db",
"name","alice",
}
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
	if want := []int{3, 4}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExtensionMethodContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
USER_N = MAP_CREATE()
USER_N = MAP_SET("m", "k")
MAP_EXIST 1
USER_N = MAP_SET("m", "k", "v")
USER_N = DT_CREATE(1)
USER_N = DT_NOCASE("d")
USER_N = DT_FROMXML("d", "schema")
USER_N = DT_ROW_REMOVE("d")
USER_N = DT_CREATE("d")
USER_N = DT_NOCASE("d", 1)
USER_N = DT_FROMXML("d", "schema", "data")
USER_N = DT_ROW_REMOVE("d", 1)
USER_N = XML_DOCUMENT(0)
USER_N = XML_SET_BYNAME("x", "p")
USER_N = XML_ADDATTRIBUTE_BYNAME("x", "p", 1)
USER_N = XML_REPLACE_BYNAME("x", "p")
USER_N = XML_DOCUMENT(0, "<x/>")
USER_N = XML_SET_BYNAME("x", "p", "v")
USER_N = XML_ADDATTRIBUTE_BYNAME("x", "p", "a")
USER_N = XML_REPLACE_BYNAME("x", "p", "<x/>")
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
	if want := []int{3, 4, 5, 7, 8, 9, 10, 15, 16, 17, 18}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}
