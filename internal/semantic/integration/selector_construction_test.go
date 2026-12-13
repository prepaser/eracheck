package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestHeaderCSVSelectorConstruction(t *testing.T) {
	for _, tc := range []struct {
		name, expression, global string
		invalid                  bool
	}{
		{"bare", `ITEMPRICE:KEY`, "", false},
		{"quoted", `ITEMPRICE:"KEY"`, "", false},
		{"number", `ITEMPRICE:0`, "", false},
		{"outer-add", `ITEMPRICE:KEY+1`, "", false},
		{"grouped-name", `ITEMPRICE:(KEY)`, "", true},
		{"grouped-operator", `ITEMPRICE:(KEY+0)`, "", true},
		{"method-argument", `ITEMPRICE:TOINT(KEY)`, "", true},
		{"grouped-constant", `ITEMPRICE:(KEY)`, "#DIM CONST KEY=0\n", false},
		{"mutable-shadow", `ITEMPRICE:KEY`, "#DIM KEY=0\n", true},
		{"concat", `ITEMPRICE:("K"+"EY")`, "", false},
		{"conditional", `ITEMPRICE:(1?"KEY"#"KEY")`, "", false},
		{"mismatched-operator", `ITEMPRICE:KEY=="KEY"`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"CSV/Item.csv": "0,KEY,10\n", "ERB/main.erb": fmt.Sprintf("@USER_F(ARG=%s)\nRETURN\n@MAIN\nRETURN\n", tc.expression)}
			if tc.global != "" {
				files["ERB/global.erh"] = tc.global
			}
			result := analyzeSemanticFiles(t, "emuera-em", files)
			if got := hasDefaultErrorAt(result, 1, ""); got != tc.invalid {
				t.Fatalf("invalid=%v: %#v", got, result.Candidates)
			}
		})
	}
}

func TestHeaderCSVSelectorProfiles(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeSemanticFiles(t, engine, map[string]string{"CSV/Item.csv": "0,KEY,10\n", "ERB/main.erb": "@USER_F(ARG=ITEMPRICE:KEY)\nRETURN\n@MAIN\nRETURN\n"})
			if hasDefaultErrorAt(result, 1, "") {
				t.Fatalf("valid selector rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestInitializerCSVSelectorConstruction(t *testing.T) {
	for _, tc := range []struct {
		expression string
		invalid    bool
	}{
		{`ITEMPRICE:KEY`, false}, {`ITEMPRICE:"KEY"`, false}, {`ITEMPRICE:(KEY)`, true}, {`ITEMPRICE:("K"+"EY")`, false},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"CSV/Item.csv": "0,KEY,10\n", "ERB/global.erh": "#DIM USER_X=" + tc.expression + "\n", "ERB/main.erb": "@MAIN\nRETURN\n"})
			var invalid bool
			for _, candidate := range result.Candidates {
				invalid = invalid || candidate.Code == "ERA170"
			}
			if invalid != tc.invalid {
				t.Fatalf("invalid=%v: %#v", invalid, result.Candidates)
			}
		})
	}
}

func TestInitializerCSVSelectorKeepsUnknownPrice(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"CSV/Item.csv":   "0,KEY,10\n",
		"ERB/global.erh": "#DIM USER_X=ITEMPRICE:KEY\n",
		"ERB/main.erb":   "@USER_F(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n",
	})
	if hasDefaultErrorAt(result, 1, "division or remainder by zero") {
		t.Fatalf("unknown price was treated as zero: %#v", result.Candidates)
	}
}

func TestHeaderCSVSelectorUnreadableTableIsUnknown(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"CSV", "ERB"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("missing", filepath.Join(root, "CSV", "Item.csv")); err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "main.erb"), []byte("@USER_F(ARG=ITEMPRICE:KEY)\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", ReservedMacroNames: contracts.ReservedMacroNames("emuera-em"), TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em", AnalysisLevel: "full", World: "closed"})
	if hasDefaultErrorAt(result, 1, "") {
		t.Fatalf("unreadable table treated as missing: %#v", result.Candidates)
	}
}

func TestQualifiedGlobalConstructionFrontier(t *testing.T) {
	for _, tc := range []struct {
		name, expression, local string
		early                   bool
	}{
		{"qualified-global", "USER_C@OTHER", "", true},
		{"global", "USER_C", "", false},
		{"system-local", "LOCAL@OTHER:0", "", false},
		{"qualified-private", "USER_P@OTHER", "#DIM CONST USER_P=1\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := fmt.Sprintf("@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X),ARG:1=%s)\n%sRETURN\n@USER_CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@OTHER\nRETURN\n", tc.expression, tc.local)
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n#DIM CONST USER_C=1\n", "main.erb": main})
			line := 3
			if tc.local != "" {
				line++
			}
			if got := hasDefaultErrorAt(result, line, "division or remainder by zero"); got == tc.early {
				t.Fatalf("later fault=%v: %#v", got, result.Candidates)
			}
		})
	}
}
