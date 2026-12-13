package flow

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestAnalyzeProjectConsumesSemanticResult(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := frontend.ResolveConfig(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(),
		FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, config)
	result.Candidates = nil
	if _, err := AnalyzeProject(root, loaded.Project, &result, config); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result, model.SemanticResult{}) {
		t.Fatalf("semantic ownership was not consumed: %#v", result)
	}
}

func TestAnalyzeProjectRejectsNilSemanticResult(t *testing.T) {
	if _, err := AnalyzeProject("", model.Project{}, nil, Options{}); err == nil {
		t.Fatal("nil semantic result accepted")
	}
}
