package proof

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type candidateDiagnosticKey struct {
	at      model.Location
	message string
}

func AddCandidates(result *WorkResult, candidates []model.DiagnosticCandidate) {
	if len(candidates) == 0 {
		return
	}
	if result.candidateLocations == nil || result.candidateIndexed > len(result.Diagnostics) {
		result.candidateLocations = make(map[model.Location]bool)
		result.candidateSeen = make(map[candidateDiagnosticKey]bool)
		result.candidateIndexed = 0
	}
	for _, existing := range result.Diagnostics[result.candidateIndexed:] {
		at := model.Location{File: existing.File, Line: existing.Line, Column: existing.Column}
		switch existing.Code {
		case "ERA100", "ERA202":
			result.candidateLocations[at] = true
		case "ERA176":
			result.candidateSeen[candidateDiagnosticKey{at: at, message: existing.Message}] = true
		}
	}
	result.candidateIndexed = len(result.Diagnostics)
	for _, candidate := range candidates {
		if candidate.Code == "ERA204" && result.candidateLocations[candidate.At] {
			continue
		}
		if candidate.Code == "ERA176" {
			key := candidateDiagnosticKey{at: candidate.At, message: candidate.Message}
			if result.candidateSeen[key] {
				continue
			}
			result.candidateSeen[key] = true
		} else if candidate.Code == "ERA100" || candidate.Code == "ERA202" {
			result.candidateLocations[candidate.At] = true
		}
		rule, ok := contracts.Rule(candidate.Code)
		if !ok {
			panic("unregistered stage diagnostic " + candidate.Code)
		}
		Add(result, flowir.Location{File: candidate.At.File, Line: candidate.At.Line, Column: candidate.At.Column}, rule.Severity, candidate.Code, candidate.Message)
	}
}

func CheckCallEventContexts(r *WorkResult, refs []flowcall.CallEventRef, calls []flowcall.Call, funcs map[string]flowir.Function, deadLines map[flowir.Location]bool, policy pkpolicy.NamePolicy, engine string) {
	reached := reachableEventFunctions(calls, funcs, deadLines, policy, engine)
	for _, ref := range refs {
		if !deadLines[ref.At] && reached[ref.Fn] {
			Add(r, ref.At, flowreport.Error, "ERA156", "CALLEVENT cannot run while an event function is active")
		}
	}
}

func reachableEventFunctions(
	calls []flowcall.Call,
	funcs map[string]flowir.Function,
	deadLines map[flowir.Location]bool,
	policy pkpolicy.NamePolicy,
	engine string,
) map[string]bool {
	reached := map[string]bool{}
	var queue []string
	for name, f := range funcs {
		if flowir.EventFunctionForRuntime(policy, engine, f.Name) && !f.Ambiguous {
			reached[name] = true
			queue = append(queue, name)
		}
	}
	if len(queue) == 0 {
		return reached
	}
	edges := make(map[string][]string)
	for _, c := range calls {
		if deadLines[c.At] {
			continue
		}
		owner, ownerOK := funcs[c.Fn]
		target, targetOK := funcs[c.Target]
		if !ownerOK || owner.Ambiguous || !targetOK || target.Ambiguous || target.Expression {
			continue
		}
		edges[c.Fn] = append(edges[c.Fn], c.Target)
	}
	for head := 0; head < len(queue); head++ {
		for _, target := range edges[queue[head]] {
			if !reached[target] {
				reached[target] = true
				queue = append(queue, target)
			}
		}
	}
	return reached
}

func CheckCommandCalls(r *WorkResult, calls []flowcall.Call, funcs map[string]flowir.Function, activeBuiltins map[string]bool, closedProfile, autoConvertArgs, allowOmittedArgs bool, context floweval.ExpressionStringTypeContext) {
	references := commandCallReferences(calls, funcs, activeBuiltins)
	addSemanticIssues(r, contracts.CheckCalls(references, closedProfile))
	for _, c := range calls {
		checkCommandCall(r, c, funcs, activeBuiltins, autoConvertArgs, allowOmittedArgs, context)
	}
}

func commandCallReferences(
	calls []flowcall.Call,
	funcs map[string]flowir.Function,
	activeBuiltins map[string]bool,
) []model.CallReference {
	references := make([]model.CallReference, 0, len(calls))
	for _, c := range calls {
		if c.Source || activeBuiltins[c.Target] {
			continue
		}
		owner, ownerOK := funcs[c.Fn]
		f, targetOK := funcs[c.Target]
		references = append(references, model.CallReference{
			At: flowir.ModelLocation(c.At), Op: c.Op, Target: c.Target,
			ArgumentCount: len(c.Args), ParameterCount: f.ParamCount, Optional: c.Optional,
			OwnerResolved: c.Fn == "" || ownerOK && !owner.Ambiguous,
			TargetDefined: targetOK, TargetDefinite: f.Definite, TargetAmbiguous: f.Ambiguous,
			TargetExpression: f.Expression, HasSignature: f.HasSignature,
		})
	}
	return references
}

func checkCommandCall(
	r *WorkResult,
	c flowcall.Call,
	funcs map[string]flowir.Function,
	activeBuiltins map[string]bool,
	autoConvertArgs, allowOmittedArgs bool, context floweval.ExpressionStringTypeContext,
) {
	if c.Source || activeBuiltins[c.Target] {
		return
	}
	if owner, ok := funcs[c.Fn]; c.Fn != "" && (!ok || owner.Ambiguous) {
		return
	}
	f, ok := funcs[c.Target]
	if !ok || f.Ambiguous {
		return
	}
	checkRefArgumentsWithContext(r, c.At, c.Target, c.Args, refArgumentContext{
		actuals: c.Actuals, argDecls: c.ArgDecls, argLocal: c.ArgLocal, function: f,
	})
	checkRequiredArguments(r, c.At, c.Target, c.Args, f, allowOmittedArgs)
	addSemanticIssues(r, contracts.CheckArgumentTypes(
		flowir.ModelLocation(c.At), c.Target, commandCallArguments(c, funcs, context),
		modelFunctionSignature(f), autoConvertArgs, false,
	))
}

func commandCallArguments(c flowcall.Call, funcs map[string]flowir.Function, context floweval.ExpressionStringTypeContext) []model.Argument {
	var local [8]model.Argument
	arguments := local[:min(len(c.Args), len(local))]
	if len(c.Args) > len(local) {
		arguments = make([]model.Argument, len(c.Args))
	}
	for i, arg := range c.Args {
		actual, known := floweval.ExpressionValueStringTypeForEngine(arg, funcs, context.Engine, context.Policy)
		if !known && i < len(c.ArgKnown) && c.ArgKnown[i] && i < len(c.Actuals) &&
			(c.Actuals[i].Value.Kind == model.ActualName || c.Actuals[i].Value.Kind == model.ActualElement || c.Actuals[i].Value.Kind == model.ActualWholeArray) {
			actual, known = c.ArgStrings[i], true
		}
		arguments[i].ValueKnown, arguments[i].ValueString = known, actual
	}
	return arguments
}

func addSemanticIssues(r *WorkResult, issues []model.DiagnosticCandidate) {
	for _, issue := range issues {
		rule, ok := contracts.Rule(issue.Code)
		if !ok {
			panic("unregistered semantic diagnostic " + issue.Code)
		}
		Add(r, flowir.Location{File: issue.At.File, Line: issue.At.Line, Column: issue.At.Column}, rule.Severity, issue.Code, issue.Message)
	}
}

func SortDiagnostics(diagnostics []flowreport.Diagnostic) {
	sort.SliceStable(diagnostics, func(i, j int) bool {
		a, b := diagnostics[i], diagnostics[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Message < b.Message
	})
}

type cycleReference struct {
	from, to  string
	at        flowir.Location
	statement model.StatementID
	site      uint32
	stackCall bool
}

type cycleCallExecution uint8

const (
	cycleCallSkipped cycleCallExecution = 1 << iota
	cycleCallPossible
)

type CycleCallSites map[model.StatementID]map[uint32]cycleCallExecution

type CallCyclePlan struct {
	Sites CycleCallSites

	references []cycleReference
}

func PrepareCallCycles(calls []flowcall.Call, refs []flowcall.ExprRef, funcs map[string]flowir.Function, activeBuiltins map[string]bool) CallCyclePlan {
	graph := make(callCycleGraph)
	for _, c := range calls {
		if validCallCycleEdge(c.Fn, c.Target, funcs, activeBuiltins) {
			graph.add(c.Fn, c.Target, !strings.Contains(c.Op, "JUMP"))
		}
	}
	for _, ref := range refs {
		if !ref.BuiltinFallback && validCallCycleEdge(ref.Fn, ref.Target, funcs, activeBuiltins) {
			graph.add(ref.Fn, ref.Target, true)
		}
	}

	components := make(map[string]int)
	for i, component := range graph.components() {
		if !graph.grows(component) {
			continue
		}
		for _, name := range component {
			components[name] = i + 1
		}
	}
	if len(components) == 0 {
		return CallCyclePlan{}
	}

	var plan CallCyclePlan
	for _, c := range calls {
		if id := components[c.Fn]; id != 0 && id == components[c.Target] {
			plan.references = append(plan.references, cycleReference{from: c.Fn, to: c.Target, at: c.At, stackCall: !strings.Contains(c.Op, "JUMP")})
		}
	}
	for _, ref := range refs {
		if id := components[ref.Fn]; id == 0 || id != components[ref.Target] || ref.BuiltinFallback {
			continue
		}
		plan.references = append(plan.references, cycleReference{
			from: ref.Fn, to: ref.Target, at: ref.At, statement: ref.Statement, site: ref.Site, stackCall: true,
		})
		if ref.Statement != 0 && ref.Site != 0 {
			if plan.Sites == nil {
				plan.Sites = make(CycleCallSites)
			}
			if plan.Sites[ref.Statement] == nil {
				plan.Sites[ref.Statement] = make(map[uint32]cycleCallExecution)
			}
			plan.Sites[ref.Statement][ref.Site] = 0
		}
	}
	return plan
}

func (p CallCyclePlan) Report(r *WorkResult, funcs map[string]flowir.Function, deadLines map[flowir.Location]bool) {
	if len(p.references) == 0 {
		return
	}
	graph := make(callCycleGraph)
	for _, ref := range p.references {
		if !deadLines[ref.at] && p.Sites[ref.statement][ref.site] != cycleCallSkipped {
			graph.add(ref.from, ref.to, ref.stackCall)
		}
	}
	for _, component := range graph.components() {
		if graph.grows(component) {
			Add(r, funcs[component[0]].At, flowreport.Info, "ERA205",
				"reachable static calls form a recursive component: "+strings.Join(component, ", "))
		}
	}
}

type callCycleGraph map[string]map[string]bool

func (g callCycleGraph) add(from, to string, stackCall bool) {
	if g[from] == nil {
		g[from] = make(map[string]bool)
	}
	g[from][to] = g[from][to] || stackCall
}

func (g callCycleGraph) components() [][]string {
	edges := make(map[string][]string, len(g))
	for from, targets := range g {
		edges[from] = make([]string, 0, len(targets))
		for to := range targets {
			edges[from] = append(edges[from], to)
		}
	}
	return flowgraph.StronglyConnected(edges, g, func(to string) string { return to })
}

func (g callCycleGraph) grows(component []string) bool {
	if len(component) == 1 {
		return g[component[0]][component[0]]
	}
	members := make(map[string]bool, len(component))
	for _, name := range component {
		members[name] = true
	}
	for _, from := range component {
		for to, stackCall := range g[from] {
			if stackCall && members[to] {
				return true
			}
		}
	}
	return false
}

func validCallCycleEdge(
	fromName, to string,
	funcs map[string]flowir.Function,
	activeBuiltins map[string]bool,
) bool {
	from, fromOK := funcs[fromName]
	target, targetOK := funcs[to]
	return fromName != "" && fromOK && !from.Ambiguous && !from.Duplicate &&
		targetOK && !target.Ambiguous && !target.Duplicate && !activeBuiltins[to]
}

func Add(r *WorkResult, at flowir.Location, sev flowreport.Severity, code, msg string) {
	addProven(r, at, sev, code, msg, "rule", msg)
}

func addProven(r *WorkResult, at flowir.Location, sev flowreport.Severity, code, msg, kind string, facts ...string) {
	rule := flowreport.ValidateRule(code, sev)
	diagnostic := flowreport.Diagnostic{File: at.File, Line: at.Line, Column: at.Column, Severity: sev, Code: code, Message: msg}
	if r.Proofs {
		diagnostic.Proof = &flowreport.Proof{
			Kind:       kind,
			Facts:      facts,
			References: []string{rule.Reference},
		}
	}
	r.Diagnostics = append(r.Diagnostics, diagnostic)
	switch sev {
	case flowreport.Error:
		r.Errors++
	case flowreport.Warn:
		r.Warnings++
	default:
		r.Infos++
	}
}
