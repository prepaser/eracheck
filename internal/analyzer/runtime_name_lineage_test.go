package analyzer

import "testing"

func TestRuntimeNameLineageRegressions(t *testing.T) {
	for _, test := range []struct {
		name, config, header, source, code string
		lines                              []int
	}{
		{"ordinal-variables", "Ignore case:YES\n", "", "@MAIN\n#DIM XS\n#DIM Xſ\nXS=1\nXſ=2\nIF Xſ==2\nPRINTL text\nENDIF\nIF XS==1\nPRINTL text\nENDIF\n", "ERA200", []int{6, 9}},
		{"exact-nbsp-variable", "Ignore case:NO\n", "", "@MAIN\n#DIM v\n#DIM v\u00a0\nv=0\nv\u00a0=1\nIF v==0\nPRINTL text\nENDIF\nIF v\u00a0==1\nPRINTL text\nENDIF\n", "ERA200", []int{6, 9}},
		{"exact-nbsp-getter", "Ignore case:NO\n", "", "@MAIN\n#DIM v\n#DIM v\u00a0\nv=1\nv\u00a0=2\nIF GETVAR(\"v\u00a0\")==2\nPRINTL text\nENDIF\nIF GETVAR(\"v\")==1\nPRINTL text\nENDIF\n", "ERA200", []int{6, 9}},
		{"ordinal-call-preservation", "Ignore case:YES\n", "#DIM GLOBAL XS\n#DIM GLOBAL Xſ\n", "@MAIN\nXſ=0\nXS=1\nCALL SET\nRESULT=1/Xſ\n@SET\nXS=2\nRETURN\n", "ERA146", []int{5}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile:  "\ufeff" + test.source,
				"globals.erh":   "\ufeff" + test.header,
				"emuera.config": test.config,
			}, Options{Engine: "emuera-em", AnalysisLevel: "full", Proofs: true})
			for _, line := range test.lines {
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == test.code && diagnostic.Line == line
				}
				if !found {
					t.Errorf("missing %s at line %d: %+v", test.code, line, result.Diagnostics)
				}
			}
		})
	}
}
