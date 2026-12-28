package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"slices"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (p *projectIR) CheckCFGs(globalConstants map[string]int, summaries, symbolFacts flowvalue.Env, available map[string]bool, closedWorld bool, invocations map[flowir.Location][]flowcall.SummaryInvocation, authorities *flowcall.Lookup, cycleSites flowproof.CycleCallSites) map[flowir.Location]bool {
	p.BindCFGAuthority(authorities)
	if p.runtimeProof != nil {
		p.runtimeProof.ResetDynamicCalls()
	}
	dead := map[flowir.Location]bool{}
	if len(p.result.RuntimeChecks) > 0 && p.result.RuntimeExcluded == nil {
		p.result.RuntimeExcluded = map[model.StatementID]bool{}
	}
	if len(p.result.RuntimeChecks) > 0 {
		p.result.RuntimeCheckIndex = make(map[model.StatementID][]int)
		for index, check := range p.result.RuntimeChecks {
			p.result.RuntimeCheckIndex[check.Statement] = append(p.result.RuntimeCheckIndex[check.Statement], index)
		}
	}
	var calls []flowcall.Call
	namedArrays := cfgNamedArrays(p.globalDecls)
	parameterizedGates := flowproof.CertifiedParameterizedGateCatalog(p.functionSummaries)
	nonReturningTargets := flowproof.ProvenNonReturningTargets(p.functionSummaries, p.namePolicy)
	for _, path := range p.files {
		var functionLines map[int]bool
		if p.cfgReportFunctions != nil {
			var selected bool
			functionLines, selected = p.cfgReportFunctions[path]
			if !selected {
				continue
			}
		}
		source := p.sources[path]
		result := flowproof.WorkResult{Result: flowreport.Result{}, Proofs: p.result.Proofs, Metrics: &p.metrics, Audit: p.result.Audit, SummaryRuntimeProof: p.result.SummaryRuntimeProof,
			RuntimeChecks: p.result.RuntimeChecks, RuntimeCheckIndex: p.result.RuntimeCheckIndex, RuntimeExcluded: p.result.RuntimeExcluded,
			LoadTimeReduction: p.result.LoadTimeReduction, CycleCallSites: cycleSites}
		result.CopyLoopIndexReports(p.result)
		currentDead := map[flowir.Location]bool{}
		config := flowproof.CfgStreamConfig{
			Result: &result, Path: path, Source: &source,
			Dimensions: p.variableSizes, NamedArrays: namedArrays,
			GlobalDecls:        p.globalDecls,
			FunctionLocalDecls: p.functionLocalDecls,
			GlobalConstants:    flowproof.ReferencedGlobalConstants(source, globalConstants, p.namePolicy),
			Functions:          p.functions, Summaries: summaries, SymbolFacts: symbolFacts,
			InvalidFunctionHeaders: p.invalidFunctionHeaders,
			Available:              available, Calls: &calls, DeadLines: currentDead,
			ClosedProfile: closedWorld, Effects: p.functionSummaries,
			Invocations: invocations, Scratch: &p.cfgScratch,
			Report: true, Engine: p.options.Engine, Authority: authorities,
			FunctionLines: functionLines,
			Metrics:       &p.metrics, NamePolicy: p.namePolicy,
		}
		config.ConfigBindings = p.configBindings
		config.GlobalConfig = flowcertificate.ReferencedConfigConstants(config.GlobalConstants, p.globalConfig)
		config.ParameterizedGates = parameterizedGates
		config.NonReturningTargets = nonReturningTargets
		config.RuntimeProof = p.runtimeProof
		config.StageTimer = p.stageTimer
		flowproof.CheckCFGConfig(config)
		p.result.Diagnostics = append(p.result.Diagnostics, result.Diagnostics...)
		p.result.Errors += result.Errors
		p.result.Warnings += result.Warnings
		p.result.Infos += result.Infos
		p.result.CollectTerminalReports(&result)
		for at := range currentDead {
			dead[at] = true
		}
	}
	// Reporting only collects new bindings. Build the project-wide indexes once.
	if p.checkedCalls != nil {
		calls = slices.DeleteFunc(calls, func(call flowcall.Call) bool {
			_, checked := p.checkedCalls[sourceCallIdentity(call)]
			return checked
		})
		p.checkedCalls = nil
	}
	p.bindDynamicCallArguments(calls)
	appendNewCalls(&p.calls, calls, p.namePolicy)
	return dead
}

func (p *projectIR) DiscoverFormCalls(globalConstants map[string]int, summaries, symbolFacts flowvalue.Env, available map[string]bool, closedWorld bool, invocations map[flowir.Location][]flowcall.SummaryInvocation, authorities *flowcall.Lookup) []flowcall.Call {
	p.BindCFGAuthority(authorities)
	namedArrays := cfgNamedArrays(p.globalDecls)
	var calls []flowcall.Call
	for _, path := range p.SummaryFormFiles() {
		var discovery flowreport.Metrics
		result := flowproof.WorkResult{Result: flowreport.Result{}, Metrics: &discovery}
		before := len(calls)
		filter, filtered := p.formDiscoveryFilters[path]
		if filtered {
			p.metrics.RecordFormFunctionSelection(len(filter), p.formDiscoveryFunctionTotals[path]-len(filter))
		} else {
			p.metrics.RecordFormFunctionSelection(p.sources[path].FunctionCount(), 0)
		}
		source := p.sources[path]
		config := flowproof.CfgStreamConfig{
			Result: &result, Path: path, Source: &source,
			Dimensions: p.variableSizes, NamedArrays: namedArrays,
			GlobalDecls:        p.globalDecls,
			FunctionLocalDecls: p.functionLocalDecls,
			GlobalConstants:    flowproof.ReferencedGlobalConstants(source, globalConstants, p.namePolicy),
			Functions:          p.functions, Summaries: summaries, SymbolFacts: symbolFacts,
			InvalidFunctionHeaders: p.invalidFunctionHeaders,
			Available:              available, Calls: &calls, DeadLines: map[flowir.Location]bool{},
			ClosedProfile: closedWorld, Effects: p.functionSummaries,
			Invocations: invocations, Scratch: &p.cfgScratch,
			Report: false, Engine: p.options.Engine, Authority: authorities,
			FunctionFilter: filter, Metrics: &discovery, NamePolicy: p.namePolicy,
		}
		config.RuntimeProof = p.runtimeProof
		flowproof.CheckCFGConfig(config)
		p.metrics.RecordFormDiscovery(
			int(discovery.CfgFunctions), int(discovery.CfgNodes), len(calls)-before,
		)
	}
	return calls
}

func (p *projectIR) BindCFGAuthority(summaries *flowcall.Lookup) {
	if p.runtimeProof == nil {
		return
	}
	p.runtimeProof.CfgAuthority = summaries.CfgAuthority(p.verificationContext, p.syntaxPolicy, flowcertificate.ProofEngineProfile(p.options.Engine))
}

func (p *projectIR) SummaryFormFiles() []string {
	if !p.formFilesReady {
		p.formDiscoveryFilters = make(map[string]map[string]bool)
		p.formDiscoveryFunctionTotals = make(map[string]int)
		for _, path := range p.files {
			source := p.sources[path]
			hasForm := false
			for index := 0; index < source.LineCount(); index++ {
				if flowir.IsFormCall(source.Line(index).Statement().Command) {
					hasForm = true
					break
				}
			}
			if !hasForm {
				continue
			}
			p.formFiles = append(p.formFiles, path)
			filter, ok := p.SummaryFormFunctionFilter(path, source)
			if ok {
				p.formDiscoveryFilters[path] = filter
			}
			if ok {
				p.formDiscoveryFunctionTotals[path] = source.FunctionCount()
			}
		}
		p.formFilesReady = true
	}
	return p.formFiles
}

// summaryFormFunctionFilter identifies named functions that contain a direct
// FORM command. A nil result requests the legacy whole-file fallback when
// source ownership cannot be established safely.
func (p *projectIR) SummaryFormFunctionFilter(path string, source flowir.Source) (map[string]bool, bool) {
	for index := 0; index < source.LineCount(); index++ {
		switch source.Line(index).Statement().Command {
		case "SKIPSTART", "SKIPEND":
			return nil, false
		}
	}
	if source.FunctionCount() == 0 {
		return nil, false
	}
	type functionRange struct {
		name        string
		declaration int
		end         int
	}
	ranges := make([]functionRange, 0, source.FunctionCount())
	filter := make(map[string]bool)
	previousEnd := 0
	for index := 0; index < source.FunctionCount(); index++ {
		function, ok := source.Function(index)
		name, valid := p.namePolicy.NormalizeDefinition(pkpolicy.NameFunctions, function.Name)
		if !ok || !valid || name == "" {
			return nil, false
		}
		if declared, exists := p.functions[name]; exists && (declared.Ambiguous || declared.Duplicate) {
			return nil, false
		}
		start := max(function.Declaration+1, 0)
		end := min(max(function.End, start), source.LineCount())
		if function.Declaration < previousEnd || function.End < start || function.End > source.LineCount() {
			return nil, false
		}
		previousEnd = end
		ranges = append(ranges, functionRange{name: name, declaration: start, end: end})
	}
	rangeIndex := 0
	for index := 0; index < source.LineCount(); index++ {
		for rangeIndex < len(ranges) && index >= ranges[rangeIndex].end {
			rangeIndex++
		}
		inside := rangeIndex < len(ranges) && index >= ranges[rangeIndex].declaration
		if flowir.IsFormCall(source.Line(index).Statement().Command) && !inside {
			return nil, false
		}
		if inside && flowir.IsFormCall(source.Line(index).Statement().Command) {
			filter[ranges[rangeIndex].name] = true
		}
	}
	return filter, true
}

func cfgNamedArrays(globals map[string]flowir.GlobalDecl) map[string][]int {
	out := make(map[string][]int, len(globals))
	for name, global := range globals {
		if !global.Known || global.Count != 1 || global.Decl.UnknownArray || len(global.Decl.Dims) == 0 {
			continue
		}
		out[name] = global.Decl.Dims
	}
	return out
}

func appendNewCalls(dst *[]flowcall.Call, values []flowcall.Call, policy pkpolicy.NamePolicy) map[string]bool {
	var changed map[string]bool
	mark := func(value flowcall.Call) {
		if changed == nil {
			changed = make(map[string]bool)
		}
		changed[flowir.StateName(policy, pkpolicy.NameFunctions, value.Fn)] = true
	}
	sourceSeen := make(map[string]int, len(*dst))
	callSeen := make(map[string]int, len(*dst))
	for index, current := range *dst {
		callSeen[callIdentity(current)] = index
		if current.At.File != "" && current.At.Line > 0 && current.At.Column > 0 {
			sourceSeen[sourceCallIdentity(current)] = index
		}
	}
	for _, value := range values {
		identity := callIdentity(value)
		sourceIdentity := sourceCallIdentity(value)
		if value.At.File != "" && value.At.Line > 0 && value.At.Column > 0 {
			if index, ok := sourceSeen[sourceIdentity]; ok {
				if mergeCallMetadata(&(*dst)[index], value) {
					mark(value)
				}
				continue
			}
		}
		if index, ok := callSeen[identity]; ok {
			if mergeCallMetadata(&(*dst)[index], value) {
				mark(value)
			}
			continue
		}
		if value.At.File != "" && value.At.Line > 0 && value.At.Column > 0 {
			sourceSeen[sourceIdentity] = len(*dst)
		}
		callSeen[identity] = len(*dst)
		*dst = append(*dst, value)
		mark(value)
	}
	return changed
}

func callIdentity(value flowcall.Call) string {
	return value.At.File + "\x00" + strconv.Itoa(value.At.Line) + "\x00" +
		strconv.Itoa(value.At.Column) + "\x00" + value.Fn + "\x00" + value.Op + "\x00" +
		value.Target + "\x00" + strings.Join(value.Args, "\x00") + "\x00" +
		strconv.FormatBool(value.Optional)
}

func (p *projectIR) bindDynamicCallArguments(calls []flowcall.Call) {
	for i := range calls {
		if args, ok := p.dynamicCallArguments[calls[i].Statement]; ok {
			calls[i].Arguments = args
		}
	}
}
