package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/summary/completion"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type completionView struct{ context *summaryVerificationContext }
type completionGraph struct{ compiled *graph.CompiledCFG }

func (g completionGraph) Size() int                  { return g.compiled.NodeCount() }
func (g completionGraph) IsNonReturning(at int) bool { return g.compiled.IsNonReturning(at) }
func (g completionGraph) Successors(at int) []int {
	raw := g.compiled.Successors(at)
	result := make([]int, len(raw))
	for i, n := range raw {
		result[i] = int(n)
	}
	return result
}
func (v completionView) Key(name string) string { return v.context.functionKey(name) }
func (v completionView) Parse(source string) (syntax.Ref, bool) {
	r, ok := v.context.expressions.parse(source)
	return r.syntaxRef(), ok
}
func (v completionView) CallPreserves(name string) bool {
	state, ok := v.context.states[v.Key(name)]
	return ok && len(state.mutations) == 0 && state.writes == 0 && state.unknown == 0
}
func (v completionView) Function(name string) (completion.Function, bool) {
	c := v.context
	state, stateOK := c.states[name]
	if stateOK && state.normalCompletion {
		_, defined := c.functionByName[name]
		return completion.Function{Complete: true, Defined: defined, Parameters: state.parameters}, true
	}
	function, ok := c.functionByName[name]
	if !ok {
		return completion.Function{}, false
	}
	f := completion.Function{Defined: true, Name: function.Name, Policy: function.NamePolicy, Parameters: state.parameters, Exit: len(function.CFG.Nodes)}
	if c.nameCounts[name] != 1 || function.ReturnDirective != "#FUNCTION" || function.StringReturn || !c.signatureFor(function) || !c.callClaims[name] {
		return f, true
	}
	info, infoOK := normalCompletionParameterInfoFor(function)
	if !infoOK || !stateOK || state.unknown != 0 {
		return f, true
	}
	program, programOK := c.programs[name]
	compiled := c.compiled[name]
	refs := false
	for _, ref := range function.RefParameters {
		refs = refs || ref
	}
	if !programOK || compiled == nil || program.unsupported || program.unknown != 0 || refs {
		return f, true
	}
	f.Valid = true
	f.Kinds, f.Refs = info.kinds, info.refs
	f.LocalScalar = func(name string) bool { return normalCompletionLocalScalar(function, name) }
	f.WritableGlobalScalar = func(name string) bool { return normalCompletionGlobalScalar(function, name) }
	readable := make(map[string]bool)
	f.ReadableGlobalScalar = func(name string) bool {
		if result, ok := readable[name]; ok {
			return result
		}
		if normalCompletionGlobalScalar(function, name) {
			readable[name] = true
			return true
		}
		if function.Context == nil || function.Context.SourceCatalog() == nil {
			return false
		}
		copy := function
		catalog := function.Context.SourceCatalog()
		copy.GlobalDeclarations = catalog.CurrentGlobalDeclarations(map[string]bool{name: true})
		for i := range copy.GlobalDeclarations {
			authority, ok := catalog.IssueGlobalDeclaration(copy.GlobalDeclarations[i])
			if !ok {
				return false
			}
			copy.GlobalDeclarations[i].SourceAuthority = &authority
		}
		result := normalCompletionGlobalScalar(copy, name)
		readable[name] = result
		return result
	}
	f.RandomSelector = func() bool { return normalCompletionRandomSelector(function) }
	f.Parameters = normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	f.Constants = normalCompletionConstants(function)
	f.Graph = completionGraph{compiled}
	f.Operations = make([]completion.Operation, len(program.operations))
	for i, op := range program.operations {
		entry := completion.Operation{Command: op.command, Source: op.source, Target: op.target, Inactive: op.inactive, UnknownCall: op.unknownCall, Assignment: completion.Assignment{Valid: op.assignment.valid, Target: op.assignment.target.syntaxRef(), Value: op.assignment.value.syntaxRef(), Operator: op.assignment.operator}}
		for _, r := range program.operationOperands(op) {
			entry.Operands = append(entry.Operands, r.syntaxRef())
		}
		for _, call := range program.calls[i] {
			entry.Calls = append(entry.Calls, completion.Call{Target: call.Target, Optional: call.Optional, Tail: call.Tail})
		}
		f.Operations[i] = entry
	}
	return f, true
}
func (c *summaryVerificationContext) certifyNormalCompletion(name string, visiting map[string]bool) bool {
	if c.completion == nil {
		c.completion = make(map[string]bool)
	}
	return completion.NewVerifier(completionView{c}, c.completion).Verify(name, visiting)
}
