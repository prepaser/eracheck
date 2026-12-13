package analyzer

import (
	"strings"
	"testing"
)

func TestCharacterCSVNumericSelectorMatchesRuntime(t *testing.T) {
	for _, test := range []struct {
		name, selector, value string
		sp                    bool
	}{
		{"hex", "0x0", "1", true}, {"binary", "0b0", "1", true},
		{"prefix", "0junk", "1", true}, {"decimal", "0", "1", true}, {"normal", "0", "0", false},
		{"hex-value", "0", "0x0", false}, {"binary-value", "0", "0b0", false}, {"prefix-value", "0", "0junk", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				"emuera.config":  "CompatiSPChara:YES\n",
				"CSV/CHARA1.CSV": "NO,1\nCFLAG," + test.selector + "," + test.value + "\n",
				"ERB/main.ERB":   "@MAIN\nIF EXISTCSV(1,1)\nPRINTL found\nENDIF\nPRINTV 1/EXISTCSV(1,1)\nRETURN\n",
			}, Options{Engine: "emuera-1824", Proofs: true})
			condition, division := "", false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 2 {
					condition = diagnostic.Message
				}
				if diagnostic.Code == "ERA146" && diagnostic.Line == 5 {
					division = true
				}
			}
			truth := "provably false"
			if test.sp {
				truth = "provably true"
			}
			if !strings.Contains(condition, truth) || division == test.sp {
				t.Fatalf("condition=%q division=%v diagnostics=%+v", condition, division, result.Diagnostics)
			}
		})
	}
	for _, selector := range []string{"0e1", "0b1e-1"} {
		t.Run("unsupported-exponent-"+selector, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				"emuera.config":  "CompatiSPChara:YES\n",
				"CSV/CHARA1.CSV": "NO,1\nCFLAG," + selector + ",1\n",
				"ERB/main.ERB":   "@MAIN\nIF EXISTCSV(1,1)\nPRINTL found\nENDIF\nPRINTV 1/EXISTCSV(1,1)\nRETURN\n",
			}, Options{Engine: "emuera-1824", Proofs: true})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" || diagnostic.Code == "ERA146" {
					t.Fatalf("uncertain selector published a proof: %+v", result.Diagnostics)
				}
			}
		})
	}
}
