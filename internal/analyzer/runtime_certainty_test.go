package analyzer

import "testing"

func TestRuntimeCertaintyBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, source, engine, code string
		files                      map[string]string
	}{
		{"conditional-const", "@MAIN\n[IF_FEATURE]\n#DIM CONST USER_A=0\n[ELSE]\n#DIM USER_A\n[ENDIF]\nUSER_A=1\n", "common", "ERA134", nil},
		{"conditional-type", "@MAIN\n[IF_FEATURE]\n#DIM USER_A\n[ELSE]\n#DIMS USER_A\n[ENDIF]\nUSER_A '= \"text\"\n", "common", "ERA148", nil},
		{"conditional-ref", "@TARGET(OUT)\n[IF_FEATURE]\n#DIM REF OUT\n[ELSE]\n#DIM OUT\n[ENDIF]\nRETURN\n@MAIN\nCALL TARGET,1\n", "common", "ERA172", nil},
		{"conditional-function-kind", "@TARGET\n[IF_FEATURE]\n#FUNCTION\n[ENDIF]\nRETURNF 1\n@MAIN\nPRINTV TARGET()\n", "common", "ERA102", nil},
		{"conditional-array", "@MAIN\n[IF_FEATURE]\n#DIMS USER_A,2\n[ELSE]\n#DIM USER_A,2\n[ENDIF]\n#DIM USER_B,2\nARRAYCOPY \"USER_A\",\"USER_B\"\n", "common", "ERA156", nil},
		{"conditional-duplicate", "@MAIN\n[IF_FEATURE]\n#DIM USER_A\n[ENDIF]\n#DIM USER_A\n", "common", "ERA130", nil},
		{"conditional-size", "@MAIN\n[IF_FEATURE]\n#LOCALSIZE 2\n[ENDIF]\n#LOCALSIZE 3\n", "common", "ERA185", nil},
		{"conditional-modifier", "@EVENTFIRST\n[IF_FEATURE]\n#ONLY\n[ENDIF]\n#SINGLE\nRETURN\n", "common", "ERA181", nil},
		{"conditional-only", "@EVENTFIRST\n[IF_FEATURE]\n#ONLY\n[ENDIF]\nRETURN\n@EVENTFIRST\n#ONLY\nRETURN\n", "common", "ERA188", nil},
		{"conditional-label", "@MAIN\n[IF_FEATURE]\n$L\n[ENDIF]\n$L\nRETURN\n", "common", "ERA012", nil},
		{"conditional-sif", "@MAIN\n[IF_FEATURE]\nSIF 1\n[ENDIF]\n", "common", "ERA034", nil},
		{"conditional-sif-gap", "@MAIN\n[IF_FEATURE]\nSIF 1\n[ENDIF]\nPRINTL live\n", "common", "ERA208", nil},
		{"dead-form-rand", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"\\@0?{RAND(0)}#safe\\@\"\n", "emuera-em", "ERA178", nil},
		{"dead-form-regex", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"\\@0?{REGEXPMATCH(\"x\",\"[\")}#safe\\@\"\n", "emuera-em", "ERA178", nil},
		{"dead-form-path", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"\\@0?{EXISTFILE(\"/absolute\")}#safe\\@\"\n", "emuera-em", "ERA214", nil},
		{"dead-form-graphics", "@MAIN\n#DIMS USER_S\nUSER_S '= @\"\\@0?{GCREATE(-1,1,1)}#safe\\@\"\n", "emuera-em", "ERA178", nil},
		{"power-large-exponent", "@MAIN\n#DIM USER_N\nUSER_N=POWER(-1,9007199254740993)\nPRINTV 1/(USER_N+1)\nRETURN\n", "common", "ERA146", nil},
		{"ambiguous-size", "@MAIN\nPRINTV FLAG:200\n", "common", "ERA137", map[string]string{"CSV/VariableSize.csv": "FLAG　,101\n"}},
		{"ambiguous-larger-size", "@MAIN\nPRINTV FLAG:2000\n", "common", "ERA137", map[string]string{"CSV/VariableSize.csv": "FLAG　,5000\n"}},
		{"ambiguous-name-bound", "@MAIN\nRETURN\n", "common", "ERA158", map[string]string{"CSV/VariableSize.csv": "FLAGNAME　,30000\n", "CSV/Flag.csv": "20000,NAME\n"}},
		{"ambiguous-gamebase", "@SYSTEM_TITLE\nDELALLCHARA\nADDDEFCHARA\nIF CHARANUM != 2\nPRINTL live\nENDIF\n", "common", "ERA200", map[string]string{"CSV/GameBase.csv": "最初からいるキャラ,2\n"}},
		{"unknown-function-policy", "@foo(USER_ARG)\n#DIM REF USER_ARG,0\nRETURN\n@MAIN\nCALL FOO,1\n", "common", "ERA172", map[string]string{"emuera.config": "\ufeff大文字小文字の違いを無視する:YES\n関数・属性については大文字小文字を無視しない:NO\n関数・属性については大文字小文字を無視しない:YES\n"}},
		{"unknown-fullwidth-policy", "\ufeff@MAIN\n#DIM CONST USER_X　=0\nPRINTV 1/USER_X\n", "emuera-em", "ERA146", map[string]string{"emuera.config": "Whitespace includes full-width space:YES\nWhitespace includes full-width space:NO\n"}},
		{"ambiguous-continuation", "@MAIN\n{\nSI\nF 1\n}\n", "common", "ERA034", map[string]string{"emuera.config": "\ufeff行連結の改行コードの置換文字列:α\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{facadeTestFile: test.source}
			for name, source := range test.files {
				files[name] = source
			}
			for _, level := range []string{"light", "full"} {
				result := analyzeFixture(t, files, Options{Engine: test.engine, AnalysisLevel: level, Proofs: true})
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == test.code {
						t.Errorf("%s: uncertain fact produced diagnostic: %+v", level, diagnostic)
					}
				}
			}
		})
	}
	for _, control := range []struct {
		source, code string
		line         int
	}{
		{"@MAIN\n#DIM USER_A\n#DIM USER_A\nRETURN\n", "ERA130", 3},
		{"@TARGET(OUT)\n#DIM REF OUT,0,0\nRETURN\n@MAIN\n#DIM USER_A,2\nCALL TARGET,USER_A\n", "ERA172", 6},
		{"@MAIN\n#DIMS USER_S\nUSER_S '= TOSTR(RAND(0))\nRETURN\n", "ERA178", 3},
	} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: control.source}, Options{Engine: "emuera-em", World: "closed"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == control.code && diagnostic.Line == control.line
		}
		if !found {
			t.Fatalf("certainty positive control %s missing: %+v", control.code, result.Diagnostics)
		}
	}
}

func TestRecursiveReturnGrowthTerminates(t *testing.T) {
	source := "@F\n#FUNCTION\nIF FLAG:0\nRETURNF 0\nENDIF\nLOCAL=F()\nRETURNF F()+1\n@MAIN\nPRINTV F()\n"
	result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("growing recursive return was treated as exact: %+v", diagnostic)
		}
	}
}
