package integration

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedBuiltinOutputEffects(t *testing.T) {
	for _, tc := range []struct {
		name, setup, call, index string
		preserved                bool
	}{
		{"xml output", "", `PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4)}`, "0", false},
		{"plain print text", "", `PRINTL @"{XML_GET("<root/>","/root",USER_S:1,4)}"`, "0", true},
		{"quoted concat text", "", `PRINTS "@" + "{XML_GET(\"<root/>\",\"/root\",USER_S:1,4)}"`, "0", true},
		{"mixed formatted and quoted", "", `PRINTS @"{ABS(1)}" + "{XML_GET(\"<root/>\",\"/root\",USER_S:1,4)}"`, "0", true},
		{"formatted print expression", "", `PRINTS @"{XML_GET("<root/>","/root",USER_S:1,4)}"`, "0", false},
		{"skipped expression branch", "", `USER_TEXT '= 0 ? @"{XML_GET("<root/>","/root",USER_S:1,4)}" # "skip"`, "0", true},
		{"skipped logical operand", "", `PRINTV 0 && STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}")`, "0", true},
		{"raw assignment interpolation", "", `USER_TEXT = @"{XML_GET("<root/>","/root",USER_S:1,4)}"`, "0", false},
		{"raw assignment braces", "", `USER_TEXT = {XML_GET("<root/>","/root",USER_S:1,4)}`, "0", false},
		{"raw assignment literal call", "", `USER_TEXT = XML_GET("<root/>","/root",USER_S:1,4)`, "0", true},
		{"plain print braces", "", `PRINTL {XML_GET("<root/>","/root",USER_S:1,4)}`, "0", true},
		{"formatted string expression", "", `USER_TEXT '= @"{XML_GET("<root/>","/root",USER_S:1,4)}"`, "0", false},
		{"quoted string expression", "", `USER_TEXT '= "{XML_GET(\"<root/>\",\"/root\",USER_S:1,4)}"`, "0", true},
		{"xml aligned", "", `PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4),6,LEFT}`, "0", false},
		{"xml width", "", `PRINTFORM {0,XML_GET("<root/>","/root",USER_S:1,4)}`, "0", false},
		{"formatted goto target", "", "GOTOFORM LABEL_{XML_GET(\"<root/>\",\"/root\",USER_S:1,4)}\n$LABEL_1", "0", false},
		{"optional formatted goto target", "", "TRYGOTOFORM LABEL_{XML_GET(\"<root/>\",\"/root\",USER_S:1,4)}\n$LABEL_1", "0", false},
		{"xml empty", "", `PRINTFORM {XML_GET("<root/>","/missing",USER_S:1,4)}`, "0", true},
		{"xml sibling", "", `PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4)}`, "1", true},
		{"table output", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n", `PRINTFORM %DT_TOXML("d",USER_S:1)%`, "0", false},
		{"table aligned", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n", `PRINTFORM %DT_TOXML("d",USER_S:1),6,RIGHT%`, "0", false},
		{"table missing", "DT_RELEASE \"d\"\n", `PRINTFORM %DT_TOXML("d",USER_S:1)%`, "0", true},
		{"table missing aligned", "DT_RELEASE \"d\"\n", `PRINTFORM %DT_TOXML("d",USER_S:1),6,RIGHT%`, "0", true},
		{"map output", "MAP_RELEASE \"m\"\nMAP_CREATE \"m\"\nMAP_SET \"m\",\"key\",\"value\"\n", `PRINTFORM %MAP_GETKEYS("m",USER_S,1)%`, "0", false},
		{"map disabled", "MAP_RELEASE \"m\"\nMAP_CREATE \"m\"\nMAP_SET \"m\",\"key\",\"value\"\n", `PRINTFORM %MAP_GETKEYS("m",USER_S,0)%`, "0", true},
		{"conditional skipped", "", `PRINTFORM \@0?{XML_GET("<root/>","/root",USER_S:1,4)}#skip\@`, "0", true},
		{"conditional executed", "", `PRINTFORM \@1?{XML_GET("<root/>","/root",USER_S:1,4)}#skip\@`, "0", false},
		{"conditional unknown", "", `PRINTFORM \@RAND:2?{XML_GET("<root/>","/root",USER_S:1,4)}#skip\@`, "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o644)
			source := "@MAIN\n#DIMS USER_S,2\n#DIMS USER_TEXT\nUSER_S:" + tc.index + " '= \"before\"\n" + tc.setup + tc.call + "\nIF USER_S:" + tc.index + "==\"before\"\nPRINTL x\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA200"
			}
			if found != tc.preserved {
				t.Fatalf("ERA200 = %v, want %v: %+v", found, tc.preserved, result.Diagnostics)
			}
		})
	}
}

func TestDisabledDebugPrintSkipsFormattedOutput(t *testing.T) {
	for _, debug := range []bool{false, true} {
		t.Run(strconv.FormatBool(debug), func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
#DIMS USER_S,2
USER_S:0 '= "before"
DEBUGPRINTFORM {XML_GET("<root/>","/root",USER_S:1,4)}
IF USER_S:0!="before"
PRINTV 1/0
ENDIF
RETURN
`), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed", Debug: debug})
			if err != nil {
				t.Fatal(err)
			}
			if !debug && hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("disabled debug output mutated the fact: %+v", result.Diagnostics)
			}
			if debug && hasDiagnostic(result, "ERA200", 5) {
				t.Fatalf("active debug output preserved the old fact: %+v", result.Diagnostics)
			}
		})
	}
}

func TestConditionalFormattedMutationsFollowSelectedBranch(t *testing.T) {
	for _, tc := range []struct {
		name, formatted, condition string
		want                       bool
	}{
		{"false branch", `\@0?{++USER_X}#skip\@`, "USER_X==0", true},
		{"false branch inactive", `\@0?{++USER_X}#skip\@`, "USER_X==1", false},
		{"true branch", `\@1?{++USER_X}#skip\@`, "USER_X==1", true},
		{"both alternatives", `\@ARG?{++USER_X}#{++USER_X}\@`, "USER_X==1", true},
		{"both alternatives inactive", `\@ARG?{++USER_X}#{++USER_X}\@`, "USER_X==2", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				source := "@MAIN(ARG)\n#DIM USER_X\n#DIM USER_Z\nUSER_X=0\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM " + tc.formatted + "\nIF " + tc.condition + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasAnyDiagnostic(result, "ERA146"); got != tc.want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedOutputMutationRetainsOtherFacts(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{`PRINTFORM {++USER_X,,LEFT}`, `PRINTS @"{++USER_X}"`, `PRINTV STRLENS(@"{++USER_X}")`} {
			for _, test := range []struct {
				condition string
				want      bool
			}{{"==1", true}, {"==0", false}} {
				t.Run(engine+"/"+command+test.condition, func(t *testing.T) {
					dir := t.TempDir()
					mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
					source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=0\nUSER_Z=0\nSKIPDISP 0\n" + command + "\nIF USER_X" + test.condition + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
					mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
					if err != nil || hasDiagnostic(result, "ERA146", 9) != test.want {
						t.Fatalf("ERA146 want %v: %v, %+v", test.want, err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestRawFormattedCallAppliesGlobalWrite(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			command   string
			condition string
			want      bool
		}{
			{`PRINTFORM {USER_F()}`, "==1", true},
			{`PRINTFORM {USER_F()}`, "!=1", false},
			{`PRINTFORM \@0?{USER_F()}#skip\@`, "==0", true},
			{`PRINTFORM \@0?{USER_F()}#skip\@{USER_F()}`, "==1", true},
			{`PRINTFORM {USER_F()}\@0?{USER_F()}#skip\@`, "==1", true},
			{`PRINTFORM {0 && USER_F()}`, "==0", true},
			{`PRINTFORM {1 && USER_F()}`, "==1", true},
			{`PRINTFORM {USER_F()+1}`, "==1", true},
			{`PRINTFORM {USER_F()}{USER_F()}`, "==1", true},
		} {
			t.Run(engine+test.command+test.condition, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nSKIPDISP 0\n" + test.command + "\nIF USER_G" + test.condition + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 8) != test.want {
					t.Fatalf("ERA146 want %v: %v, %+v", test.want, err, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedOutputTypeFailureStopsFollowingDiagnostics(t *testing.T) {
	for _, test := range []struct {
		form string
		want bool
	}{
		{`{1}`, true},
		{`{"text"}`, false},
		{`{1,"wide"}`, false},
		{`%1%`, false},
		{`%"text","wide"%`, false},
		{`\@"text"?yes#no\@`, false},
	} {
		t.Run(test.form, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM " + test.form + "\nPRINTV 1/USER_Z\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(result, "ERA146", 6) != test.want {
				t.Fatalf("ERA146 want %v: %v, %+v", test.want, err, result.Diagnostics)
			}
		})
	}
}

func TestSkippedFormattedCallPreservesLocalFact(t *testing.T) {
	for _, test := range []struct {
		name, setup, form string
		want              bool
	}{
		{"conditional", "SKIPDISP 0", `\@0?{USER_F()}#OK\@`, true},
		{"skipped display", "SKIPDISP 1", `{USER_F()}`, true},
		{"evaluated", "SKIPDISP 0", `{USER_F()}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + test.setup + "\nPRINTFORM " + test.form + "\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF 1/0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 7) != test.want {
				t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
			}
		})
	}
}

func TestFormattedOutputArgumentEvaluation(t *testing.T) {
	for _, tc := range []struct {
		name, setup, call string
		want              bool
	}{
		{"missing resource", "XML_RELEASE \"missing\"\n", `PRINTFORM {XML_GET_BYNAME("missing","/root",++USER_X,4)}`, false},
		{"existing resource", "XML_RELEASE \"missing\"\nXML_DOCUMENT \"missing\",\"<root/>\"\n", `PRINTFORM {XML_GET_BYNAME("missing","/root",++USER_X,4)}`, true},
		{"string reference", "", `PRINTFORM {XML_GET("<root/>","/root",USER_S:++USER_X,4)}`, false},
		{"numeric output", "", `PRINTFORM {XML_GET("<root/>","/root",++USER_X,4)}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_X\n#DIMS USER_S,2\nUSER_X=0\nSKIPDISP 0\n" + tc.setup + tc.call + "\nIF USER_X!=0\nPRINTV 1/0\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasAnyDiagnostic(result, "ERA146"); got != tc.want {
				t.Fatalf("ERA146=%v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestFormattedOutputSkipsTrackedLogicalOperands(t *testing.T) {
	for _, tc := range []struct {
		op    string
		value int
	}{
		{"&&", 0},
		{"!&", 0},
		{"||", 1},
		{"!|", 1},
	} {
		t.Run(tc.op, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			source := "@MAIN\n#DIMS USER_S,2\n#DIM USER_N\nUSER_S:0 '= \"before\"\nUSER_N=" + strconv.Itoa(tc.value) + "\nPRINTV USER_N " + tc.op + ` STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}")` + "\nIF USER_S:0!=\"before\"\nPRINTV 1/0\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasAnyDiagnostic(result, "ERA146") {
				t.Fatalf("skipped formatted output changed the array: %+v", result.Diagnostics)
			}
		})
	}
}
