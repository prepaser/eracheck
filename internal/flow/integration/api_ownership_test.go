package integration

import (
	"testing"

	flow "github.com/prepaser/eracheck/internal/flow"
	model "github.com/prepaser/eracheck/internal/model"
)

func TestAnalyzeProjectRejectsNilSemanticResult(t *testing.T) {
	if _, err := flow.AnalyzeProject("", model.Project{}, nil, model.Config{}); err == nil {
		t.Fatal("nil semantic result accepted")
	}
}
