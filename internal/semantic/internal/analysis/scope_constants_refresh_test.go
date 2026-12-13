package analysis

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestRefreshedLocalDimensionsUseTheirOwnScopeConstants(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_G = 2\n",
		"main.erb":   "@F\n#DIM USER_A, USER_G + 1\n#DIM CONST USER_L = USER_G + 1\n#DIM USER_B, USER_G\nRETURN\n@G\n#DIM USER_A, USER_G + 2\n#DIM CONST USER_L = USER_G + 2\nRETURN\n",
	})
	want := map[string][]int{"F:USER_A": {3}, "F:USER_B": {2}, "G:USER_A": {4}}
	for _, variable := range result.Variables {
		key := variable.Function + ":" + variable.Name
		dimensions, ok := want[key]
		if !ok {
			continue
		}
		if variable.UnknownArray || !slices.Equal(variable.Dimensions, dimensions) {
			t.Fatalf("%s dimensions = %v (unknown %v), want %v", key, variable.Dimensions, variable.UnknownArray, dimensions)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing variables: %v", want)
	}
}

func TestLocalScopeConstantsAreRebuiltBetweenRefreshes(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	if err := os.WriteFile(path, []byte("@F\n#DIM USER_A, USER_G + 1\n#DIM CONST USER_L = 2\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM CONST USER_G = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	requireCleanSource(t, loaded)
	a := PrepareLoading(loaded.Project, model.Config{Engine: "emuera-em"}).analyzer
	for _, source := range loaded.Project.SourceView() {
		if !isHeader(source) {
			a.file(source)
		}
	}
	a.resolveInitialValues()
	a.refreshLocalDeclarations()
	indices := a.symbols.ScopeIndices("F", path)
	local, ok := indices["USER_L"]
	if !ok {
		t.Fatal("missing local constant")
	}
	value := a.result.Variables[local]
	if !value.ConstKnown || value.ConstValue != 2 {
		t.Fatalf("initial local constant = %v, %v", value.ConstValue, value.ConstKnown)
	}
	value.ConstValue = 3
	a.symbols.SetVariable(local, value)
	a.refreshLocalDeclarations()
	array := a.result.Variables[indices["USER_A"]]
	if array.UnknownArray || !slices.Equal(array.Dimensions, []int{3}) {
		t.Fatalf("refreshed dimensions = %v (unknown %v), want [3]", array.Dimensions, array.UnknownArray)
	}
}

func TestDefaultsKeepLocalAndGlobalConstantsSeparate(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_G = 2\n",
		"main.erb":   "@F(ARG=1/USER_L)\n#DIM CONST USER_L = 1\nRETURN\n@G(ARG=1/USER_L)\n#DIM CONST USER_L = 0\nRETURN\n@H(ARG=1/USER_G)\n#DIM USER_L\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 1) || !hasInitialValueCandidate(result, "ERA176", 4) || hasInitialValueCandidate(result, "ERA176", 7) {
		t.Fatalf("default diagnostics do not reflect each scope: %#v", result.Candidates)
	}
}
