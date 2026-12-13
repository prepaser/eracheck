package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/contracts"
	flow "github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

const (
	SelectorAuditARG               = flow.SelectorAuditARG
	SelectorAuditTarget            = flow.SelectorAuditTarget
	SelectorAuditSameStatementCopy = flow.SelectorAuditSameStatementCopy
	SelectorAuditReachingWriteRead = flow.SelectorAuditReachingWriteRead
	ERA200AuditCondition           = flow.ERA200AuditCondition
	ERA200AuditRegion              = flow.ERA200AuditRegion
	ERA200OriginAssignment         = flow.ERA200OriginAssignment
	ERA200OriginSummary            = flow.ERA200OriginSummary
	ERA200OriginJoin               = flow.ERA200OriginJoin
	ERA200OriginExplicit           = flow.ERA200OriginExplicit
	ERA200OriginNonReturn          = flow.ERA200OriginNonReturn
	ERA200OriginEmptyCase          = flow.ERA200OriginEmptyCase
	ERA200CauseExplicitTransfer    = flow.ERA200CauseExplicitTransfer
	ERA200CauseNonReturning        = flow.ERA200CauseNonReturning
	ERA200CauseEmptyCase           = flow.ERA200CauseEmptyCase
)

const auditDiagnosticsFailure = "audit = %#v, diagnostics = %#v"

func analyzeAllAudits(t *testing.T, source string) (analyzer.Result, analyzer.AnalysisAudit) {
	t.Helper()
	root := t.TempDir()
	return analyzeAuditFiles(t, root, map[string][]byte{testMainFile: []byte(source)})
}

func analyzeAuditFiles(t *testing.T, root string, files map[string][]byte) (analyzer.Result, analyzer.AnalysisAudit) {
	t.Helper()
	for name, data := range files {
		mustWriteFile(t, filepath.Join(root, name), data, 0o600)
	}
	config, err := frontend.ResolveConfig(root, model.Config{})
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
	result, audit, err := flow.AnalyzeProjectAudits(root, loaded.Project, &semantics, config)
	if err != nil {
		t.Fatal(err)
	}
	flow.MergeCandidates(&result, loaded.Candidates, semanticCandidates)
	return analyzer.Result(result), analyzer.AnalysisAudit{
		ERA200: audit.ERA200, Selectors: audit.Selectors, Suppressions: audit.Suppressions,
		LineageSuppressions: audit.LineageSuppressions, ProofOutcomes: audit.ProofOutcomes,
		ProofOutcomeSummary: audit.ProofOutcomeSummary,
	}
}

func analyzeERA200Audit(t *testing.T, source string) (analyzer.Result, []analyzer.ERA200AuditRecord) {
	result, audit := analyzeAllAudits(t, source)
	return result, audit.ERA200
}

func summaryHasProvenFalseCondition(result analyzer.Result, line int) bool {
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == line && diagnostic.Message == "condition is provably false from abstract data flow" {
			return true
		}
	}
	return false
}
