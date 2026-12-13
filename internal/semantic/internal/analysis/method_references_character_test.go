package analysis

import "testing"

func TestCharacterMethodsAcceptCharacterScalars(t *testing.T) {
	source := `@MAIN
#DIM USER_OUT
ADDVOIDCHARA
USER_OUT = FINDCHARA(CALLNAME, "")
USER_OUT = FINDLASTCHARA(CALLNAME, "")
USER_OUT = CMATCH(CALLNAME, "")
USER_OUT = FINDCHARA(NO, 0)
USER_OUT = CMATCH(NO, 0)
USER_OUT = FINDCHARA(ISASSI, 0)
USER_OUT = CMATCH(ISASSI, 0)
RETURN
`
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, engine)
		if got := arrayContractDiagnostics(result); len(got) != 0 {
			t.Fatalf("%s rejected valid character scalar methods: %#v", engine, got)
		}
	}
}

func TestModernCMATCHAcceptsOrdinaryVariableArrays(t *testing.T) {
	source := `@MAIN
#DIM USER_OUT
#DIM USER_NUM, 2
#DIMS USER_TEXT, 2
ADDVOIDCHARA
USER_OUT = CMATCH(USER_NUM, 0)
USER_OUT = CMATCH(USER_TEXT, "")
RETURN
`
	modern := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, "emuera-em")
	if got := arrayContractDiagnostics(modern); len(got) != 0 {
		t.Fatalf("modern CMATCH rejected native Any variables: %#v", got)
	}
	for _, engine := range []string{"common", "emuera-1824"} {
		result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, engine)
		if got := arrayContractDiagnostics(result); len(got) != 2 {
			t.Fatalf("%s changed legacy CMATCH character contract: %#v", engine, got)
		}
	}
}

func TestModernCMATCHAcceptsNativeAnySystemScalars(t *testing.T) {
	source := `@MAIN
#DIM USER_OUT
ADDVOIDCHARA
USER_OUT = CMATCH(CHARANUM, 0)
USER_OUT = CMATCH(LASTLOAD_TEXT, "")
USER_OUT = CMATCH(RAND, 0)
RETURN
`
	modern := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, "emuera-em")
	if got := arrayContractDiagnostics(modern); len(got) != 1 {
		t.Fatalf("modern CMATCH rejected native Any scalar or accepted RAND: %#v", got)
	}
	for _, engine := range []string{"common", "emuera-1824"} {
		result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, engine)
		if got := arrayContractDiagnostics(result); len(got) != 3 {
			t.Fatalf("%s changed legacy CMATCH scalar contract: %#v", engine, got)
		}
	}
}

func TestCharacterArrayOnlyMethodsRejectCharacterScalars(t *testing.T) {
	source := `@MAIN
#DIM USER_OUT
ADDVOIDCHARA
USER_OUT = SUMCARRAY(NO)
USER_OUT = MAXCARRAY(NO)
USER_OUT = MINCARRAY(NO)
USER_OUT = INRANGECARRAY(NO, 0, 1)
RETURN
`
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, engine)
		want := 4
		if engine == "emuera-1824" {
			want = 3
		}
		if got := arrayContractDiagnostics(result); len(got) != want {
			t.Fatalf("%s scalar character array diagnostics: %#v", engine, got)
		}
	}
}

func TestCharacterMethodsRejectKnownTargetValueTypeMismatches(t *testing.T) {
	source := `@MAIN
#DIM USER_OUT
ADDVOIDCHARA
USER_OUT = FINDCHARA(CALLNAME, 0)
USER_OUT = FINDLASTCHARA(NO, "x")
USER_OUT = CMATCH(NAME, 0)
RETURN
`
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": source}, engine)
		if got := arrayContractDiagnostics(result); len(got) != 3 {
			t.Fatalf("%s accepted mismatched character method value types: %#v", engine, got)
		}
	}
}
