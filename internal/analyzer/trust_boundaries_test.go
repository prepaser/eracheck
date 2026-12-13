package analyzer

import (
	"path/filepath"
	"testing"
)

func TestRuntimeDiagnosticsRequirePossibleExecution(t *testing.T) {
	for _, test := range []struct{ name, source string }{
		{"literal branch", "@MAIN\nIF 0\nPRINTV 1 / 0\nENDIF\n"},
		{"method branch", "@MAIN\nIF 0\nPRINTV RAND(0)\nENDIF\n"},
		{"quit", "@MAIN\nQUIT\nPRINTV 1 / 0\n"},
		{"throw", "@MAIN\nTHROW \"stop\"\nPRINTV 1 / 0\n"},
		{"tail", "@MAIN\nJUMP STOP\nPRINTV 1 / 0\n@STOP\nRETURN\n"},
		{"optional tail", "@MAIN\nTRYJUMP STOP\nPRINTV 1 / 0\n@STOP\nRETURN\n"},
		{"optional goto", "@MAIN\nTRYGOTO END\nPRINTV 1 / 0\n$END\nRETURN\n"},
		{"optional tail list", "@MAIN\nTRYJUMPLIST\nFUNC STOP\nENDFUNC\nPRINTV 1 / 0\n@STOP\nRETURN\n"},
		{"array tail", "@MAIN\n#DIM A,2\nRETURN\nPRINTV A:2\n"},
		{"array branch", "@MAIN\n#DIM A,2\nIF 0\nPRINTV A:2\nENDIF\n"},
		{"loop tail", "@MAIN\n#DIM A,1\nRETURN\nFOR I,0,2\nA:I=0\nNEXT\n"},
	} {
		for _, level := range []string{"light", "medium", "heavy", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{facadeTestFile: test.source}, Options{Engine: "emuera-em", AnalysisLevel: level})
				for _, diagnostic := range result.Diagnostics {
					switch diagnostic.Code {
					case "ERA138", "ERA146", "ERA164", "ERA178":
						t.Fatalf("execution fault in unreachable source: %+v", diagnostic)
					}
				}
			})
		}
	}
}

func TestUnknownConditionalDoesNotMutateStructuralState(t *testing.T) {
	for _, body := range []string{"ELSE", "ENDIF", "NEXT", "WEND", "LOOP", "CATCH", "ENDCATCH", "ENDDATA", "ENDFUNC", "IF 1"} {
		for _, level := range []string{"light", "medium", "full"} {
			t.Run(body+"/"+level, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{facadeTestFile: "@MAIN\n[IF_FEATURE]\n" + body + "\n[ENDIF]\nRETURN\n"}, Options{AnalysisLevel: level})
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Severity == Error {
						t.Fatalf("unknown branch supplied structural evidence: %+v", diagnostic)
					}
				}
			})
		}
	}
}

func TestRuntimeDiagnosticsRespectTryGotoListOrder(t *testing.T) {
	source := "@MAIN\nGOTO RUN\n$BEFORE\nPRINTV 1/0\nRETURN\n$RUN\nTRYGOTOLIST\nFUNC BEFORE\nFUNC AFTER\nENDFUNC\n$AFTER\nRETURN\n"
	for _, level := range []string{"light", "full"} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{AnalysisLevel: level})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 4
		}
		if !found {
			t.Errorf("%s lost the first existing backward label: %+v", level, result.Diagnostics)
		}
	}
}

func TestInvalidSourceCannotSupplyRuntimeFacts(t *testing.T) {
	for _, test := range []struct {
		name, source, globals, config, file, code string
		line                                      int
	}{
		{"global", "@MAIN\nPRINTV BAD:1\n", "#DIM CONST BAD\n", "", "globals.erh", "ERA170", 1},
		{"declaration", "@MAIN\n#DIM CONST　USER_X=0\nPRINTV 1/USER_X\n", "", "Whitespace includes full-width space:NO\n", facadeTestFile, "ERA159", 2},
		{"header", "@F(ARG　=1)\n#FUNCTION\nRETURNF 0\n@MAIN\nIF F()==0\nPRINTL dead\nENDIF\n", "", "Whitespace includes full-width space:NO\n", facadeTestFile, "ERA159", 1},
		{"case", "@MAIN\nSELECTCASE ARG\nCASE 1　TO　3\nPRINTL a\nCASE 2\nPRINTL b\nENDSELECT\n", "", "Whitespace includes full-width space:NO\n", facadeTestFile, "ERA159", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{facadeTestFile: test.source}
			if test.globals != "" {
				files["globals.erh"] = test.globals
			}
			if test.config != "" {
				files["emuera.config"] = test.config
			}
			result := analyzeFixture(t, files, Options{Engine: "emuera-em", Encoding: "utf-8"})
			invalid := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == test.code && diagnostic.Line == test.line && filepath.Base(diagnostic.File) == test.file {
					invalid = true
				}
				switch diagnostic.Code {
				case "ERA133", "ERA138", "ERA146", "ERA200":
					t.Fatalf("invalid source supplied a runtime fact: %+v", diagnostic)
				}
			}
			if !invalid {
				t.Fatalf("fixture did not produce its source error %s at %s:%d: %+v", test.code, test.file, test.line, result.Diagnostics)
			}
		})
	}
}

func TestRuntimeSpecificFactsRequireSelectedEngine(t *testing.T) {
	for _, test := range []struct {
		name, source, code string
	}{
		{"exact result", "@MAIN\nMAP_RELEASE \"m\"\nIF RESULT != 1\nPRINTL dead\nENDIF\n", "ERA200"},
		{"effect", "@MAIN\n#DIM USER_X\n#DIM USER_N\nUSER_X=0\nUSER_N=DT_CLEAR(\"t\")\nPRINTV 1/USER_X\n", "ERA146"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{facadeTestFile: test.source}, Options{
					Engine: engine, World: "closed", Builtins: map[string]bool{"HOTKEY_STATE": true, "DT_CLEAR": true},
				})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == test.code
					if engine == "common" && diagnostic.Code == "ERA177" {
						t.Fatalf("recognized extension reported as undefined: %+v", diagnostic)
					}
				}
				if found != (engine == "emuera-em") {
					t.Fatalf("engine-specific fact present=%t: %+v", found, result.Diagnostics)
				}
			})
		}
	}
}

func TestCommonDecodingUsesAgreedStatements(t *testing.T) {
	for _, test := range []struct {
		name, prefix, engine string
		want                 bool
	}{
		{"ASCII", "", "common", true},
		{"divergent comment", "; α\n", "common", true},
		{"selected", "; α\n", "emuera-em", true},
		{"BOM", "\xef\xbb\xbf; α\n", "common", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{facadeTestFile: test.prefix + "@MAIN\nPRINTV 1/0\n"}, Options{Engine: test.engine})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
				if diagnostic.Code == "ERA001" {
					t.Fatalf("valid divergent decoding rejected: %+v", diagnostic)
				}
			}
			if found != test.want {
				t.Fatalf("decoding-derived fact present=%t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCommonDecodingRetainsDifferentRuntimeBranches(t *testing.T) {
	source := "@MAIN\nIF UNICODEBYTE(\"α\")==945\nPRINTV 1/0\nENDIF\n"
	result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "common"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("decoding-dependent branch supplied a runtime fact: %+v", diagnostic)
		}
	}
}
