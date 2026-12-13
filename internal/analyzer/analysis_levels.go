package analyzer

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

func analyzeWithStageTimings(root string, options Options) (Result, []stagemetrics.Entry, error) {
	timer := stagemetrics.New()
	result, err := analyzeWithStageTimer(root, options, timer)
	return result, timer.Snapshot(), err
}

func analyzeWithStageTimer(root string, options Options, timer *stagemetrics.Collector) (Result, error) {
	result, _, err := analyzeWithStages(root, options, timer, false)
	return result, err
}

func analyzeWithStageAudits(root string, options Options, timer *stagemetrics.Collector, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	return analyzeWithStages(root, options, timer, true, selection...)
}

func analyzeWithStages(root string, options Options, timer *stagemetrics.Collector, audited bool, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	config, err := frontend.ResolveConfig(root, options)
	if err != nil {
		return Result{}, AnalysisAudit{}, err
	}
	result, audit, err := analyzeWithConfig(root, config, timer, audited, selection...)
	if len(audit.ProofOutcomes) != 0 {
		context := model.NewAuditReplayContext(options, config)
		for i := range audit.ProofOutcomes {
			audit.ProofOutcomes[i].Replay = context
		}
	}
	return result, audit, err
}

func ReplayProofOutcomes(root, engine string, replay *model.AuditReplayContext) ([]ProofOutcomeAuditRecord, error) {
	config, err := frontend.ResolveConfig(root, replay.Options(engine))
	if err != nil {
		return nil, err
	}
	if !replay.Matches(config) {
		return nil, fmt.Errorf("audit analysis configuration changed")
	}
	_, audit, err := analyzeWithConfig(root, config, nil, true, AuditSelection{ERA200: true, ProofOutcomes: true})
	return audit.ProofOutcomes, err
}

func analyzeWithConfig(root string, config model.Config, timer *stagemetrics.Collector, audited bool, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	loaded, err := load(root, config, timer, audited)
	if err != nil {
		return Result{}, AnalysisAudit{}, err
	}
	policy := model.AnalysisPolicyFor(config.AnalysisLevel)
	analysisTimer := timer
	if audited && (!policy.LocalFlow || !loaded.Runtime.AbstractNamesSupported()) {
		analysisTimer = nil
	}
	result, audit, err := analyzeConditionalProjections(root, loaded, config, analysisTimer, audited, selection...)
	if err != nil {
		return Result{}, AnalysisAudit{}, err
	}
	if audited && analysisTimer != nil {
		for _, metric := range flow.AnalysisMetrics(result) {
			analysisTimer.Counter(metric.Name, metric.Value)
		}
	}
	sources := loaded.Project.SourceView()
	var settings, preprocessing int
	for _, source := range sources {
		settings += source.RuntimeSettingSites
		preprocessing += source.PreprocessingSites
	}
	if loaded.EncodingAmbiguities+settings+preprocessing > 0 {
		counts := model.EnsureWithheld(&result.Analysis, policy.Level)
		counts.Encoding = loaded.EncodingAmbiguities
		counts.RuntimeSettings = settings
		counts.Preprocessing = preprocessing
	}
	files := len(sources)
	if loaded.IncompleteAuxiliaryData || files != result.Files {
		if result.Analysis == nil {
			result.Analysis = &model.AnalysisInfo{Level: policy.Level}
		}
		result.Analysis.IncompleteAuxiliaryData = loaded.IncompleteAuxiliaryData
		if files != result.Files {
			result.Analysis.AnalyzedFiles = &files
		}
	}
	if audited {
		audit.Inputs = loaded.Inputs
		if len(selection) == 0 || selection[0].Suppressions {
			audit.Suppressions = append(loaded.Suppressions[:len(loaded.Suppressions):len(loaded.Suppressions)], audit.Suppressions...)
		}
	}
	return result, audit, nil
}

func load(root string, config model.Config, timer *stagemetrics.Collector, collectInputs bool) (frontend.Result, error) {
	finish := timer.Begin("frontend")
	defer finish()
	return frontend.Analyze(frontend.Request{
		Root: root, Excludes: config.Exclude, Defines: config.Defines,
		Engine: config.Engine, Encoding: config.Encoding,
		ReservedMacroNames: contracts.ReservedMacroNames(config.Engine),
		TypedOperands:      contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(), Debug: config.Debug, CollectInputs: collectInputs, CaptureProjections: true,
	})
}

func analyzeLoaded(root string, loaded frontend.Result, config model.Config, timer *stagemetrics.Collector, audited bool, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	return analyzeLoadedProjected(root, loaded, config, timer, audited, nil, selection...)
}

func analyzeLoadedProjected(root string, loaded frontend.Result, config model.Config, timer *stagemetrics.Collector, audited bool, paths map[string]map[int]bool, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	return analyzeLoadedPrepared(root, loaded, config, timer, audited, paths, nil, selection...)
}

func analyzeLoadedPrepared(root string, loaded frontend.Result, config model.Config, timer *stagemetrics.Collector, audited bool, paths map[string]map[int]bool, prepared *model.SemanticResult, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	var audit AnalysisAudit
	policy := model.AnalysisPolicyFor(config.AnalysisLevel)
	if !policy.Semantic {
		var loadingCandidates []model.DiagnosticCandidate
		if len(loaded.Project.LoaderFacts().UserTableSources) != 0 {
			finishLoading := timer.Begin("loading")
			loadingCandidates = semantic.PrepareLoading(loaded.Project, config).TableCandidates()
			finishLoading()
		}
		result, err := flow.SourceResult(loaded.Project, config, root)
		if err != nil {
			return Result{}, audit, err
		}
		flow.MergeCandidates(&result, loaded.Candidates, loadingCandidates, frontend.CheckStructure(loaded.Project))
		return result, audit, nil
	}
	var semantics model.SemanticResult
	if prepared != nil {
		semantics = *prepared
	} else {
		finishSemantic := timer.Begin("semantic")
		semantics = semantic.PrepareLoading(loaded.Project, config).Analyze()
		finishSemantic()
	}
	semanticCandidates := semantics.Candidates
	var result Result
	var err error
	if !policy.LocalFlow {
		result, err = flow.AnalyzeStaticProject(root, loaded.Project, &semantics, config)
	} else if audited && loaded.Runtime.AbstractNamesSupported() {
		var flowAudit flow.AnalysisAudit
		result, flowAudit, err = flow.AnalyzeProjectedProjectAuditsWithTiming(root, loaded.Project, &semantics, config, timer, paths, selection...)
		audit = AnalysisAudit{
			ERA200: flowAudit.ERA200, Selectors: flowAudit.Selectors,
			Suppressions:        flowAudit.Suppressions,
			LineageSuppressions: flowAudit.LineageSuppressions,
			ProofOutcomes:       flowAudit.ProofOutcomes,
			ProofOutcomeSummary: flowAudit.ProofOutcomeSummary,
		}
	} else {
		if timer == nil {
			result, err = flow.AnalyzeProject(root, loaded.Project, &semantics, config)
		} else {
			result, err = flow.AnalyzeProjectWithTiming(root, loaded.Project, &semantics, config, timer)
		}
	}
	if err != nil {
		return Result{}, AnalysisAudit{}, err
	}
	structureCandidates := []model.DiagnosticCandidate(nil)
	if !policy.LocalFlow || !loaded.Runtime.AbstractNamesSupported() {
		structureCandidates = frontend.CheckStructure(loaded.Project)
	}
	flow.MergeCandidates(&result, loaded.Candidates, semanticCandidates, structureCandidates)
	return result, audit, nil
}
