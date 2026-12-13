package analyzer

import "testing"

func TestUnrelatedConditionalKeepsPrivateVariableAuthority(t *testing.T) {
	main := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nSKIPDISP 0\nUSER_N=0\nPRINTV SQRT(--USER_N)\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
	for _, test := range []struct {
		name, other string
	}{
		{"conditional header", "@OTHER\n[IF_FEATURE]\nPRINTL conditional\n[ENDIF]\nRETURN\n"},
		{"conditional body", "@OTHER\n#DIM USER_Q\nUSER_Q=1\n[IF_FEATURE]\nPRINTL conditional\n[ENDIF]\nRETURN\n"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, world := range []string{"open", "closed"} {
				t.Run(test.name+"/"+engine+"/"+world, func(t *testing.T) {
					result := analyzeFixture(t, map[string]string{facadeTestFile: main, "other.erb": test.other}, Options{
						Engine: engine, World: world, AnalysisLevel: "full",
					})
					var first, tail bool
					for _, diagnostic := range result.Diagnostics {
						first = first || diagnostic.Code == "ERA178" && diagnostic.Line == 6
						tail = tail || diagnostic.Code == "ERA146" && diagnostic.Line == 8
					}
					if !first || tail {
						t.Fatalf("diagnostics: %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestUnrelatedConditionalDeclarationKeepsArrayCopyBinding(t *testing.T) {
	main := "@MAIN\n#DIM USER_Z\n#DIMS USER_DEST\nUSER_Z=0\nUSER_DEST '= \"LOCALS\"\nSKIPDISP 0\nARRAYCOPY \"FLAG\",USER_DEST\nPRINTV 1/USER_Z\nRETURN\n"
	other := "@OTHER\n[IF_FEATURE]\n#DIM USER_Q\n[ENDIF]\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{facadeTestFile: main, "other.erb": other}, Options{
				Engine: engine, World: "closed", AnalysisLevel: "full",
			})
			var first, tail bool
			for _, diagnostic := range result.Diagnostics {
				first = first || diagnostic.Code == "ERA156" && diagnostic.Line == 7
				tail = tail || diagnostic.Code == "ERA146" && diagnostic.Line == 8
			}
			if !first || tail {
				t.Fatalf("diagnostics: %+v", result.Diagnostics)
			}
		})
	}
}
