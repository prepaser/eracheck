package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func analyzeMetadataDefault(t *testing.T, engine, source string) model.SemanticResult {
	t.Helper()
	return analyzeSemanticFiles(t, engine, map[string]string{"main.erb": source})
}

func analyzeSemanticFiles(t *testing.T, engine string, files map[string]string) model.SemanticResult {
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
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: engine, ReservedMacroNames: contracts.ReservedMacroNames(engine),
		TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return semantic.Analyze(loaded.Project, model.Config{Engine: engine, AnalysisLevel: "full", World: "closed"})
}

func TestMetadataDefaultArgumentTypes(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct{ expression, method string }{
			{`POWER(GETNUM(ITEMPRICE, "KEY"), "bad")`, "POWER"},
			{`GETNUM(ITEMPRICE, 123)`, "GETNUM"},
			{`TOSTR(GETNUM(USER_T:0, "KEY", "x"))`, "GETNUM"},
		} {
			t.Run(engine+"/"+test.expression, func(t *testing.T) {
				result := analyzeMetadataDefault(t, engine, "@F(ARG="+test.expression+")\n#DIM USER_T,1\nRETURN\n@MAIN\nRETURN\n")
				for _, candidate := range result.Candidates {
					if candidate.Code == "ERA176" && strings.Contains(candidate.Message, `invalid "`+test.method+`" call: invalid arguments`) {
						return
					}
				}
				t.Fatalf("missing %s argument type diagnostic: %#v", test.method, result.Candidates)
			})
		}
	}
}

func TestMetadataDefaultIntegerBounds(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em"} {
		for _, name := range []string{"__INT_MAX__", "__INT_MIN__"} {
			t.Run(engine+"/"+name, func(t *testing.T) {
				result := analyzeMetadataDefault(t, engine, "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/"+name+"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
				for _, candidate := range result.Candidates {
					if candidate.Code == "ERA176" {
						t.Fatalf("nonzero integer bound rejected: %#v", result.Candidates)
					}
				}
			})
		}
	}
}

func TestSwapDoesNotPublishCertifiedVariableEffect(t *testing.T) {
	result := analyzeMetadataDefault(t, "common", "@MAIN\n#DIM USER_A\n#DIM USER_B\nSWAP USER_A,USER_B\nRETURN\n")
	if len(result.Candidates) != 0 || len(result.RuntimeEffects) != 0 {
		t.Fatalf("valid SWAP changed semantic output: candidates=%#v effects=%#v", result.Candidates, result.RuntimeEffects)
	}
}
