package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func SourceResult(project model.Project, options Options, roots ...string) (flowreport.Result, error) {
	result, err := sourceResult(project, options, roots...)
	if err != nil {
		return flowreport.Result{}, err
	}
	return result.Public(), nil
}

func sourceResult(project model.Project, options Options, roots ...string) (*flowproof.WorkResult, error) {
	if err := validateRuntimeOptions(options); err != nil {
		return nil, err
	}
	result := flowproof.NewAnalysisResult(1, project.FileCount(), options.Proofs,
		model.AnalysisPolicyFor(options.AnalysisLevel).InfoForSources(project.SourcesComplete()))
	result.LoadTimeReduction = project.LoaderFacts().Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
	names := model.NamePolicyForRuntime(project.LoaderFacts().Runtime)
	functions := make(map[string]struct{})
	encodings := map[flowir.SourceEncoding]int{}
	for _, source := range project.SourceView() {
		if source.Encoding != "" {
			encodings[flowir.SourceEncoding(source.Encoding)]++
		}
		for _, function := range source.Functions {
			name := strings.TrimSpace(source.IR.Symbol(function.Name))
			if normalized, ok := names.NormalizeDefinition(model.NameFunctions, name); ok {
				name = normalized
			}
			functions[name] = struct{}{}
		}
	}
	result.Functions = len(functions)
	if len(roots) != 0 {
		addEncodingSummary(result, roots[0], encodings)
	}
	return result, nil
}

func AnalyzeStaticProject(root string, project model.Project, semantics *model.SemanticResult, options Options) (flowreport.Result, error) {
	result, err := analyzeStaticProject(root, project, semantics, options)
	if err != nil {
		return flowreport.Result{}, err
	}
	return result.Public(), nil
}

func analyzeStaticProject(root string, project model.Project, semantics *model.SemanticResult, options Options) (*flowproof.WorkResult, error) {
	if semantics == nil {
		return nil, fmt.Errorf("semantic result is nil")
	}
	result, err := sourceResult(project, options, root)
	if err != nil {
		return nil, err
	}
	loader := project.LoaderFacts()
	names := flowir.ProofNamePolicy(loader.Runtime)
	active, err := builtinProfile(options, names)
	if err != nil {
		return nil, err
	}
	functions := functionsFromSemanticWithPolicy(*semantics, names)
	flowproof.CheckCommandCalls(result, callsFromSemanticWithPolicy(*semantics, names), functions, active, closedWorld(options) && project.SourcesComplete() && !project.SourceSetAmbiguous(), loader.AutoConvertArguments, loader.AllowOmittedArguments, floweval.ExpressionStringTypeContext{Engine: options.Engine, Policy: names, Custom: options.Builtins})
	result.Functions = len(functions)
	if !loader.Runtime.AbstractNamesSupported() {
		result.Functions = len(semantics.Functions)
	}
	result.RuntimeChecks = semantics.RuntimeChecks
	available := make(map[string]bool, len(functions))
	for name, function := range functions {
		if function.Definite && !function.Ambiguous && !function.Duplicate {
			available[name] = true
		}
	}
	flowproof.ExcludeUnreachableRuntimeChecks(result, project, options, available)
	flowproof.ReportRuntimeChecks(result)
	return result, nil
}

func (p *projectIR) CheckLocalSemantics() {
	options := p.options
	symbolFacts := p.ProjectSymbolFacts()
	summaries := flowvalue.Env{}
	addDisabledBuiltinFacts(summaries, options.Engine)
	addRuntimeValueFacts(summaries, symbolFacts)
	var authorities *flowcall.Lookup
	if p.runtimeProof != nil {
		authorities = authorities.WithExistCSV(p.runtimeProof.ExistCSV, p.runtimeProof.HasExistCSV)
		authorities = authorities.WithERD(p.runtimeProof.Erd, p.runtimeProof.HasERD)
	}
	p.CheckCFGs(flowproof.GlobalConstValues(p.globalDecls), summaries, symbolFacts, p.AvailableFunctions(), closedWorld(options) && !p.sourcesIncomplete, nil, authorities, nil)
	p.result.Functions = len(p.functions)
	flowproof.CheckCommandCalls(p.result, p.calls, p.functions, p.activeBuiltins, closedWorld(options) && !p.sourcesIncomplete, p.autoConvertArgs, p.allowOmittedArgs, floweval.ExpressionStringTypeContext{Engine: options.Engine, Policy: p.namePolicy, Custom: options.Builtins})
	addEncodingSummary(p.result, p.root, p.encodings)
}
