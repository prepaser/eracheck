package flow

import (
	"os"
	"path/filepath"

	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"

	"github.com/prepaser/eracheck/internal/semantic"
)

func analyzeAuditFiles(t *testing.T, files map[string][]byte) (Result, AnalysisAudit) {
	t.Helper()
	root := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := frontend.ResolveConfig(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Excludes: config.Exclude, Defines: config.Defines, Engine: config.Engine, Debug: config.Debug,
		TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	semantics := semantic.Analyze(loaded.Project, config)
	semanticCandidates := semantics.Candidates
	semantics.Candidates = nil
	result, audit, err := AnalyzeProjectAudits(root, loaded.Project, &semantics, config)
	if err != nil {
		t.Fatal(err)
	}
	MergeCandidates(&result, loaded.Candidates, semanticCandidates)
	return result, audit
}
