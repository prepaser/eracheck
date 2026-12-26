package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func analyzeFixture(t *testing.T, files map[string]string, options Options) Result {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, options)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestFalsePositiveBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, source, forbidden string
	}{
		{"unknown-ref-rank", "@TARGET(OUT)\n[IF_FEATURE]\n#DIM REF OUT,0,0\n[ENDIF]\nRETURN\n@MAIN\n#DIM USER_A,2\nCALL TARGET,USER_A\n", "ERA172"},
		{"unknown-continuation", "@MAIN\n[IF FEATURE]\n{\nSIF 1\n}\nPRINTL guarded\n[ENDIF]\n", "ERA034"},
		{"forward-builtin-shadow", "@MAIN\n#DIM USER_N\nUSER_N = TOSTR()\n@TOSTR\n#FUNCTION\nRETURNF 1\n", "ERA148"},
		{"form-modulo", "@MAIN\n#DIM CONST USER_N = 3\nCALLFORM TARGET_%TOSTR(USER_N % 2)%\n@TARGET_1\nRETURN\n", "ERA204"},
		{"form-unicode-modulo", "@MAIN\n#DIM CONST USER_N = 3\nCALLFORM TARGET_%TOSTR(USER_N　%　2)%\n@TARGET_1\nRETURN\n", "ERA204"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{facadeTestFile: test.source}, Options{Engine: "emuera-em", World: "closed"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == test.forbidden || diagnostic.Severity == Error {
					t.Fatalf("invalid or falsely diagnosed fixture: %+v", result.Diagnostics)
				}
			}
		})
	}
	for _, control := range []struct {
		source, code string
		line         int
	}{
		{"@TARGET(OUT)\n#DIM REF OUT,0,0\nRETURN\n@MAIN\n#DIM USER_A,2\nCALL TARGET,USER_A\n", "ERA172", 6},
		{"@MAIN\n#DIM USER_N\nUSER_N = TOSTR()\nRETURN\n", "ERA148", 3},
		{"@MAIN\n#DIM CONST USER_N = 3\nCALLFORM TARGET_%TOSTR(USER_N % 2)%\nRETURN\n", "ERA204", 3},
	} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: control.source}, Options{Engine: "emuera-em", World: "closed"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == control.code && diagnostic.Line == control.line
		}
		if !found {
			t.Fatalf("positive control %s missing: %+v", control.code, result.Diagnostics)
		}
	}
}

func TestFunctionPostAliases(t *testing.T) {
	for _, test := range []struct {
		name  string
		files map[string]string
	}{
		{
			name: "global-element-zero",
			files: map[string]string{
				"global.erh":   "#DIM GLOBAL USER_G,2\n",
				facadeTestFile: "@SET\nUSER_G:0=1\nRETURN\n@MAIN\nUSER_G=2\nCALL SET\nIF USER_G==2\nPRINTV 1/0\nENDIF\n",
			},
		},
		{
			name: "character-selector",
			files: map[string]string{
				facadeTestFile: "@SET\nCFLAG:0:0=2\nRETURN\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nCFLAG:0=1\nCALL SET\nIF CFLAG:0!=2\nPRINTV 1/0\nENDIF\n",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, test.files, Options{Engine: "emuera-em", World: "closed"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Fatalf("stale post-state alias: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestLazyLocalUsesSelectedProvider(t *testing.T) {
	for _, main := range []string{"0-main.erb", "zz-main.erb"} {
		t.Run(main, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				"lazyloading.cfg": ".\n", "lazyloading.dat": "OTHER\tz-selected.erb\n",
				"ERB/a-shadow.erb":   "@OTHER\n#LOCALSIZE 1\nRETURN\n",
				"ERB/z-selected.erb": "@OTHER\n#LOCALSIZE 3\nRETURN\n",
				"ERB/" + main:        "@MAIN\n#DIM USER_N\nUSER_N = SETVAR(\"LOCAL@OTHER:2\",1)\n",
			}, Options{})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA178" {
					t.Fatalf("shadowed bounds used: %+v", diagnostic)
				}
			}
		})
	}
}

func TestStringEqualDoesNotHideNonReturn(t *testing.T) {
	result := analyzeFixture(t, map[string]string{facadeTestFile: "@STOP(ARGS)\n#FUNCTIONS\nWHILE 1\nWEND\n@SINK(ARGS)\nRETURN\n@MAIN\nCALL SINK(STOP(\"a=b\"))\nPRINTL never\n"}, Options{})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 9 {
			return
		}
	}
	t.Fatalf("required nonreturn call lost: %+v", result.Diagnostics)
}

func TestBuiltinHeaderArgumentsAreChecked(t *testing.T) {
	for _, source := range []string{"@F(ARG=ABS())\nRETURN\n", "@F(ARG:ABS())\nRETURN\n", "@F(ARG:ABS(1,2))\nRETURN\n", "@F(ARG:ABS(\"x\"))\nRETURN\n"} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA176"
		}
		if !found {
			t.Errorf("invalid header accepted: %q, %+v", source, result.Diagnostics)
		}
	}
}

func TestMixedEncodingSummaryAtEveryLevel(t *testing.T) {
	for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
		result := analyzeFixture(t, map[string]string{
			"utf8.erb":  "\ufeff@MAIN\nRETURN\n",
			"cp932.erb": "@OTHER\n;\x82\xa0\nRETURN\n",
		}, Options{AnalysisLevel: level})
		count := 0
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA003" {
				count++
			}
		}
		if count != 1 {
			t.Errorf("%s mixed encoding summary count=%d", level, count)
		}
	}
}

func TestDiagnosticBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, source, globals, code string
		want                        bool
	}{
		{"ref-element-zero", "@SET_REF(USER_X)\n#DIM REF USER_X\nUSER_X:0 = 1\nRETURN\n@MAIN\n#DIM TABLE,2\nTABLE = 0\nCALL SET_REF(TABLE)\nPRINTV 1 / TABLE\n", "", "ERA146", false},
		{"ref-actual-zero", "@SET_REF(USER_X)\n#DIM REF USER_X\nUSER_X = 1\nRETURN\n@MAIN\n#DIM TABLE,2\nTABLE = 0\nCALL SET_REF(TABLE:0)\nPRINTV 1 / TABLE\n", "", "ERA146", false},
		{"ref-actual-array", "@SET_REF(USER_X)\n#DIM REF USER_X\nUSER_X = 0\nRETURN\n@MAIN\n#DIM TABLE,2\nTABLE = 2\nCALL SET_REF(TABLE:1)\nPRINTV 1 / TABLE:0\n", "", "ERA146", true},
		{"ref-written-element-disjoint", "@SET_REF(USER_X)\n#DIM REF USER_X\nUSER_X:1 = 0\nRETURN\n@MAIN\n#DIM TABLE,2\nTABLE = 2\nCALL SET_REF(TABLE:1)\nPRINTV 1 / TABLE:0\n", "", "ERA146", false},
		{"xor-call", "@MAIN\nPRINTV 0^ABS(1)\n", "", "ERA177", false},
		{"complement-call", "@MAIN\nPRINTV ~ABS(1)\n", "", "ERA177", false},
		{"call-index", "@PICK(ARG)\n#FUNCTION\nRETURNF 0\n@MAIN\nPRINTV USER_A:PICK(0)\n", "#DIM CONST PICK = 3\n#DIM USER_A,2\n", "ERA138", false},
		{"qualified-local-index", "@OTHER\n#LOCALSIZE 2\nRETURN\n@MAIN\nPRINTV LOCAL@OTHER:2\n", "", "ERA138", true},
		{"qualified-local-unknown-size", "@OTHER\n#LOCALSIZE UNKNOWN\nRETURN\n@MAIN\nPRINTV LOCAL@OTHER:2\n", "", "ERA138", false},
		{"goto-interpolation", "@MAIN\nTRYGOTOLIST\nFUNC LABEL%TOSTR(1)%\nENDFUNC\nRETURN\n$LABEL1\nRETURN\n", "", "ERA046", false},
		{"goto-prefix", "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"A\"\nTRYGOTOLIST\nFUNC LABEL%USER_NAME%\nENDFUNC\nRETURN\n$LABELA\nRETURN\n", "", "ERA204", false},
		{"header-equal", "@F(ARG:STRLENS(\"a=b\"))\nRETURN\n", "", "ERA176", false},
		{"header-escape", "@F(ARG:STRLENS(\"\\\"\"))\nRETURN\n", "", "ERA176", false},
		{"header-literal-space", "@F(ARG:STRLENS(\"a b\"),ARG:STRLENS(\"ab\"))\nRETURN\n", "", "ERA175", false},
		{"form-call", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"%MISSING()%\"\n", "", "ERA177", true},
		{"form-call-prefix", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"value%MISSING()%\"\n", "", "ERA177", true},
		{"form-dead-divisor", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"\\@0?%1 / 0%#safe\\@\"\n", "", "ERA146", false},
		{"form-unknown-divisor", "@MAIN(ARG)\n#DIMS USER_S\nUSER_S '= @\"\\@ARG?%1 / 0%#safe\\@\"\n", "", "ERA146", false},
		{"form-type", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"%ABS(\"x\")%\"\n", "", "ERA178", true},
		{"form-divisor", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"%1 / 0%\"\n", "", "ERA146", true},
		{"form-index", "@MAIN\n#DIMS USER_S\n#DIM USER_A,2\nUSER_S '= @\"%USER_A:3%\"\n", "", "ERA138", true},
		{"form-compact-modulo", "@TARGET(ARGS,OUT)\n#DIM REF OUT\nRETURN\n@MAIN\n#DIM USER_N\nCALL TARGET,@\"%TOSTR(USER_N%2)%\",USER_N\n", "", "ERA172", false},
		{"form-modulo-call", "@MAIN\n#DIM USER_N\nPRINTFORM %TOSTR(USER_N%2)+MISSING()%\n", "", "ERA177", true},
		{"raw-print", "@MAIN\nPRINTL %MISSING()% A:3 {1 / 0}\n", "", "ERA177", false},
		{"unknown-ternary", "@MAIN(ARG)\n#DIM USER_Z\nUSER_Z=0\nPRINTV ARG ? 1 / USER_Z # 7\n", "", "ERA146", false},
		{"unknown-logical", "@MAIN(ARG)\n#DIM USER_Z\nUSER_Z=0\nPRINTV ARG && 1 / USER_Z\n", "", "ERA146", false},
		{"unreachable-divisor", "@MAIN\nRETURN\nPRINTV 1 / 0\n", "", "ERA146", false},
		{"literal-divisor", "@MAIN\nPRINTV 1 / 0\n", "", "ERA146", true},
		{"dimension-fault", "@MAIN\n#DIM USER_A,1 / 0\nRETURN\n", "", "ERA151", true},
		{"local-size-fault", "@MAIN\n#LOCALSIZE 1 / 0\nRETURN\n", "", "ERA151", true},
		{"constant-fault", "@MAIN\n#DIM CONST VALUE = ABS(1 / 0)\nRETURN\n", "", "ERA170", true},
		{"default-fault", "@F(ARG=1 / 0)\nRETURN\n", "", "ERA176", true},
		{"formal-index-fault", "@F(ARG:1 / 0)\nRETURN\n", "", "ERA176", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{facadeTestFile: test.source}
			if test.globals != "" {
				files["globals.erh"] = test.globals
			}
			result := analyzeFixture(t, files, Options{Engine: "emuera-em", World: "closed"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == test.code
			}
			if found != test.want {
				t.Fatalf("%s present=%t, want %t: %+v", test.code, found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestLiteralRuntimeChecksRespectReturnAtShallowDepth(t *testing.T) {
	for _, level := range []string{"light", "medium", "heavy", "full"} {
		for _, source := range []string{
			"@MAIN\nRETURN\nPRINTV 1 / 0\n",
			"@MAIN\nRETURNF 0\nPRINTV 1 / 0\n",
			"@MAIN\nRETURN\n$ENTRY\nPRINTV 1 / 0\n",
		} {
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{AnalysisLevel: level})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Errorf("%s reports runtime fault after return: %+v", level, diagnostic)
				}
			}
		}
	}
	for _, source := range []string{
		"@MAIN(ARG)\nSIF ARG\nRETURN\nPRINTV 1 / 0\n",
		"@MAIN(ARG)\nIF ARG\nRETURN\nENDIF\nPRINTV 1 / 0\n",
		"@MAIN(ARG)\nGOTOFORM {ARG}\nRETURN\n$ENTRY\nPRINTV 1 / 0\n",
	} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{AnalysisLevel: "light"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146"
		}
		if !found {
			t.Errorf("potentially reachable fault suppressed in %q: %+v", source, result.Diagnostics)
		}
	}
}

func TestRuntimeSpecificFormArgumentTypeStaysUnknown(t *testing.T) {
	for _, call := range []string{
		`CALL TARGET, DT_CELL_GETS("t",0,"c")`,
		`CALLFORM %USER_NAME%, DT_CELL_GETS("t",0,"c")`,
	} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: "@TARGET(ARG)\nRETURN\n@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"TARGET\"\n" + call + "\n"}, Options{
			Engine: "emuera-1824", Builtins: map[string]bool{"DT_CELL_GETS": true},
		})
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA154" {
				t.Errorf("unavailable builtin return type inferred: %+v", diagnostic)
			}
		}
	}
}

func TestFormalBuiltinKeepsFunctionCaseWhenVariablesFold(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		facadeTestFile:  "@F(ARG:abs(1))\nRETURN\n",
		"emuera.config": "Ignore case:YES\nDo not ignore case for functions and attributes:YES\n",
	}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "light"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA176" {
			t.Fatalf("modern EM rejected a folded builtin name: %+v", result.Diagnostics)
		}
	}
}

func TestCaseSeparatorPreservesMissingCalls(t *testing.T) {
	for _, clause := range []string{"1 TO (2), BAD(2)", "1 TO(BAD(2))", "1 TO+BAD(2)"} {
		source := "@MAIN(ARG)\nSELECTCASE ARG\nCASE " + clause + "\nPRINTL hit\nENDSELECT\nRETURN\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{World: "closed"})
		if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA177" || result.Diagnostics[0].Message != `undefined expression function "BAD"` {
			t.Errorf("%s: %+v", clause, result.Diagnostics)
		}
	}
}

func TestCaseKeywordAndCompactRange(t *testing.T) {
	for _, clause := range []string{"TO(2)", "1 + TO (2)", "1 TO TO(2)", "1 TO (TO(2))", `@"%TO(2)%"`, `@"\@0?%TO(2)%#ok\@"`} {
		source := "@MAIN(ARG)\nSELECTCASE ARG\nCASE " + clause + "\nPRINTL hit\nENDSELECT\nRETURN\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{World: "closed"})
		if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA159" || result.Diagnostics[0].Line != 3 {
			t.Errorf("%s: %+v", clause, result.Diagnostics)
		}
	}
	for _, clause := range []string{"1 TO+3", "USER_X++TO(3)"} {
		source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSELECTCASE 2\nCASE " + clause + "\nPRINTL hit\nCASEELSE\nPRINTV 1/USER_Z\nENDSELECT\nRETURN\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{World: "closed", Engine: "emuera-em"})
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Severity == Error {
				t.Errorf("%s: %+v", clause, result.Diagnostics)
			}
		}
	}
}

func TestInvalidOperandPreservesIndependentBlockErrors(t *testing.T) {
	files := map[string]string{facadeTestFile: "@MAIN\nENDIF\nPRINTFORM hello%a\nENDIF\n"}
	for _, level := range []string{"light", "full"} {
		result := analyzeFixture(t, files, Options{AnalysisLevel: level})
		got := result.Diagnostics
		if len(got) != 3 || got[0].Code != "ERA022" || got[0].Line != 2 || got[1].Code != "ERA159" || got[2].Code != "ERA022" || got[2].Line != 4 {
			t.Errorf("%s: %+v", level, got)
		}
	}
}

func TestMalformedOutputKeepsIndependentStructureChecks(t *testing.T) {
	for body, want := range map[string]string{
		"IF ARG\nELSE\nELSE\nENDIF":                             "ERA021",
		"SELECTCASE ARG\nCASE 1\nCASEELSE\nCASEELSE\nENDSELECT": "ERA025",
		"BREAK":                 "ERA035",
		"CONTINUE":              "ERA035",
		"REPEAT 2\nBREAK\nREND": "",
		"IF (1\nELSE\nENDIF":    "",
	} {
		source := "@MAIN(ARG)\nPRINTFORM hello%a\n" + body + "\nRETURN\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{})
		var got []string
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Severity == Error && diagnostic.Code != "ERA159" {
				got = append(got, diagnostic.Code)
			}
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: got %v, want %s", body, got, want)
		}
	}
}
