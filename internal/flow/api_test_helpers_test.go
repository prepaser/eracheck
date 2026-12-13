package flow

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/semantic"
)

func analyzeProject(root string, options Options) (*projectIR, error) {
	config, err := frontend.ResolveConfig(root, options)
	if err != nil {
		return nil, err
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Excludes: config.Exclude, Defines: config.Defines, Engine: config.Engine, Encoding: config.Encoding, Debug: config.Debug,
		TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		return nil, err
	}
	semantics := semantic.Analyze(loaded.Project, config)
	semanticCandidates := semantics.Candidates
	semantics.Candidates = nil
	project, err := analyzeLoadedProject(root, loaded.Project, &semantics, config)
	if err != nil {
		return project, err
	}
	flowproof.AddCandidates(project.result, loaded.Candidates)
	flowproof.AddCandidates(project.result, semanticCandidates)
	flowproof.SortDiagnostics(project.result.Diagnostics)
	return project, nil
}
