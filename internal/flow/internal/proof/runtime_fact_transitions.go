package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func (v runtimeFactLineageVerifier) RuntimeFactLineageTransition(
	index int,
	node flowcfg.Node,
	name string,
) (pklineage.RuntimeFactTransition, bool) {
	if transition, ok := v.RuntimeFactSkippedOutputPreservation(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactTerminalOutputPreservation(index, node, name); ok {
		return transition, true
	}
	if v.proof != nil && node.Command() == "SKIPDISP" && name == "RESULT" {
		ir := flowcfg.CfgNodeIR(node)
		value, ok := flowir.EvalOperandConst(ir.CachedExpression(), nil)
		var input *pklineage.RuntimeFactLineageWitness
		var constant *proofsource.ConstDeclarationAuthority
		owner := flowir.StatementFunctionOwner(ir)
		if !ok {
			operand := ir.CachedExpression()
			if expression, parsed := operand.Node(); parsed && expression.Kind == model.ExprName {
				source := flowir.StateName(v.proof.NamePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(expression.Symbol()))
				state, reached := v.states.Reader(index)
				if reached && source != "RESULT" {
					if previous, present := state.LookupFact(flowstate.NewFactKey(source)); present && previous.IsConstant() {
						catalog := v.proof.DeclarationCatalog()
						proof, valid := catalog.IssueConstDeclaration(owner, source, flowcertificate.KernelProofValue(previous))
						if !valid {
							proof, valid = catalog.IssueConstDeclaration("", source, flowcertificate.KernelProofValue(previous))
						}
						if valid {
							value, ok, constant = previous.Min, true, &proof
						} else if proof, valid := v.RuntimeFactLineageWitness(index, source, previous); valid {
							value, ok, input = previous.Min, true, &proof
						}
					}
				}
			}
		}
		if ok {
			witness := pklineage.RuntimeFactWitness{Kind: pklineage.RuntimeFactMethodResult, Source: v.proof.Source(ir), Fact: name,
				Value: pklineage.Constant(flowir.BoolInt(value != 0)), NamePolicy: v.proof.NamePolicy,
				SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, SourceValue: input, SourceConstant: constant,
				ConstantValue: pklineage.Constant(value), Authority: v.proof.CfgAuthority,
				FunctionOwner: owner, FunctionIdentity: flowir.StatementFunctionIdentity(ir)}
			return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
		}
	}
	if witness, ok := v.copiedValue(index, flowcfg.CfgNodeIR(node), name); ok {
		return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
	}
	if flowcfg.AbsentOptionalCallPreserves(node, v.proof) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), name)
		witness.AbsentOptionalCall = true
		if form := node.AbsentFormCall; form != nil {
			witness.AbsentOptionalFormTarget = form.Target
			witness.AbsentOptionalFormProof = form.Proof
			witness.AbsentOptionalSlots = form.Slots
		}
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if transition, ok := v.RuntimeFactFormChoiceTransition(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactGlobalIncrementTransition(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactGlobalIncrementReturnTransition(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactSourceCallPreservation(index, node, name); ok {
		return transition, true
	}
	if node.RawStringAssignment || regularFormattedOutput(node.Command()) {
		if transition, ok := v.RuntimeFactRawFormattedCallTransition(index, node, name); ok {
			return transition, true
		}
	}
	if transition, ok := v.NestedIncrementTransition(index, node, name); ok {
		return transition, true
	}
	if v.proof != nil && nestedPrintIncrementTarget(node, name, v.proof.NamePolicy) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), name)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if transition, ok := v.CharacterDataElementAssignmentTransition(index, name); ok {
		return transition, true
	}
	if transition, ok := v.SelectorAssignment(index, name); ok {
		return transition, true
	}
	if len(v.invocations[node.Location()]) > 1 && !runtimeFactBuiltinCall(node) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), name)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if lineage, call := runtimeFactCallLineage(node, name, flowvalue.Value{}, v.effects, v.invocations, v.proof); call {
		return v.RuntimeFactCallLineageTransition(index, node, name, lineage)
	}
	ir := flowcfg.CfgNodeIR(node)
	effect, found := runtimeFactEffect(v.proof, ir, name)
	if !found {
		effect, found = v.directAssignmentRuntimeEffect(ir, name)
	}
	if !found {
		return v.RuntimeFactUnrelatedTransition(index, node, ir, name)
	}
	return v.RuntimeFactEffectTransition(index, ir, name, effect)
}

func (v runtimeFactLineageVerifier) copiedValue(index int, ir flowir.Statement, name string) (pklineage.RuntimeFactWitness, bool) {
	assignment, assigned := ir.CachedAssignment()
	if v.proof == nil || !assigned || assignment.Operator != "=" || !assignment.Value.Parsed {
		return pklineage.RuntimeFactWitness{}, false
	}
	effect, written := v.directAssignmentRuntimeEffect(ir, name)
	if !written {
		return pklineage.RuntimeFactWitness{}, false
	}
	rhs := assignment.Value
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactWitness{}, false
	}
	result := floweval.EvalAbstractStateID(rhs.Arena, rhs.Expression, floweval.Context{Reader: state})
	if !result.IsConstant() {
		return pklineage.RuntimeFactWitness{}, false
	}
	if v.lineage == nil {
		v.lineage = &runtimeLineageScratch{}
	}
	if v.lineage.reads == nil {
		cfg := graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		}
		v.lineage.reads = pklineage.NewRuntimeFactReads(cfg, func(at int, fact string) (pklineage.RuntimeFactTransition, bool) {
			return v.RuntimeFactLineageTransition(at, v.nodes[at], fact)
		})
	}
	witness, ok := runtimeEffectFactWitness(v.proof, ir, effect, name, result, flowvalue.Unknown())
	if !ok {
		return pklineage.RuntimeFactWitness{}, false
	}
	if floweval.ExpressionHasStateMutation(rhs.Arena, rhs.Expression) {
		owner := flowir.StatementFunctionOwner(ir)
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: rhs.Arena, ID: rhs.Expression}, state, rhs.Source(),
			flowcertificate.SummaryDeclarationSource{Authority: v.proof, Owner: owner, Statement: model.StatementID(ir.Index())}, owner)
		if v.lineage.reads.BindOrderedCopy(&witness, index, uint32(ir.Index()), flowcertificate.KernelProofCertificate(certificate)) {
			return witness, true
		}
	}
	sourceName, ok := assignmentSourceFact(rhs, v.proof.NamePolicy)
	if !ok {
		return pklineage.RuntimeFactWitness{}, false
	}
	source, value, present := v.writeOrigin(ir, state, sourceName)
	if !present || !value.IsConstant() {
		return pklineage.RuntimeFactWitness{}, false
	}
	if !v.lineage.reads.BindCopy(&witness, index, source, flowcertificate.KernelProofValue(value)) {
		return pklineage.RuntimeFactWitness{}, false
	}
	return witness, true
}

func assignmentSourceFact(operand flowir.OperandIR, policy pkpolicy.NamePolicy) (string, bool) {
	arena := operand.Arena
	name := ""
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !arena.Contains(id) {
			return false
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprName:
			current := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
			if current == "" || name != "" && name != current {
				return false
			}
			name = current
			return true
		case model.ExprArray:
			if node.Count != 1 {
				return false
			}
			subscript := arena.NodeAt(arena.ArgumentAt(int(node.Left)))
			current := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
			if subscript.Kind != model.ExprInteger || subscript.Integer() != 0 || current == "" || name != "" && name != current {
				return false
			}
			name = current
			return true
		case model.ExprUnary:
			if floweval.IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
				return false
			}
			return visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		}
		return false
	}
	ok := visit(operand.Expression)
	return name, ok && name != ""
}

func (v runtimeFactLineageVerifier) RuntimeFactSkippedOutputPreservation(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil || !flowir.PrintValueCommand(node.Command()) {
		return pklineage.RuntimeFactTransition{}, false
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	foundTarget := false
	for _, operand := range operands {
		expression, ok := operand.Node()
		if !ok || expression.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operand.Arena.SymbolValue(expression.Symbol())) {
			continue
		}
		target := operand.Arena.NodeAt(expression.Left)
		if target.Kind == model.ExprName && v.proof.NamePolicy.Equal(pkpolicy.NameVariables, operand.Arena.SymbolValue(target.Symbol()), fact) {
			foundTarget = true
			break
		}
	}
	if !foundTarget {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
	found := false
	for _, declaration := range witness.Declarations {
		if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, fact) {
			found = true
			break
		}
	}
	if !found {
		witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{
			Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact},
		})...)
	}
	cfg := graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	if !pklineage.VerifyRuntimeStatementPreservationWithCFG(witness, cfg).Certified {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactTerminalOutputPreservation(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || !flowir.PrintValueCommand(node.Command()) && !regularFormattedOutput(node.Command()) {
		return pklineage.RuntimeFactTransition{}, false
	}
	text := node.Operands()
	if !strings.ContainsAny(text, "/%") || !strings.Contains(text, "++") && !strings.Contains(text, "--") {
		return pklineage.RuntimeFactTransition{}, false
	}
	operands := append([]flowir.OperandIR(nil), flowcfg.CfgNodeEvaluatedOperands(node, false)...)
	if regularFormattedOutput(node.Command()) {
		fragments := floweval.FormattedExpressionEffectSources(flowcfg.CfgNodeIR(node).Statement().Operands)
		if len(fragments) != 2 {
			return pklineage.RuntimeFactTransition{}, false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = v.proof.NamePolicy
		operands = []flowir.OperandIR{flowir.NewOperandIRIn(arena, fragments[0]), flowir.NewOperandIRIn(arena, fragments[1])}
	}
	if len(operands) != 2 || !operands[0].Parsed || !operands[1].Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	first, parsed := operands[0].Node()
	if parsed && first.Kind == model.ExprCall {
		fragments := floweval.FormattedExpressionEffectSources(operands[0].Source())
		if len(fragments) != 1 {
			return pklineage.RuntimeFactTransition{}, false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = v.proof.NamePolicy
		operands[0] = flowir.NewOperandIRIn(arena, fragments[0])
		first, parsed = operands[0].Node()
	}
	if !parsed || first.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operands[0].Arena.SymbolValue(first.Symbol())) {
		return pklineage.RuntimeFactTransition{}, false
	}
	target := operands[0].Arena.NodeAt(first.Left)
	if target.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, operands[0].Arena.SymbolValue(target.Symbol()), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	root, ok := operands[1].Node()
	if !ok || root.Kind != model.ExprBinary || operands[1].Arena.SymbolValue(root.Symbol()) != "/" && operands[1].Arena.SymbolValue(root.Symbol()) != "%" {
		return pklineage.RuntimeFactTransition{}, false
	}
	divisor := operands[1].Arena.NodeAt(root.Right)
	if divisor.Kind != model.ExprName {
		return pklineage.RuntimeFactTransition{}, false
	}
	name := flowir.StateName(v.proof.NamePolicy, pkpolicy.NameVariables, operands[1].Arena.SymbolValue(divisor.Symbol()))
	if name == fact {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(name))
	if !found || !value.IsConstant() || value.Min != 0 {
		return pklineage.RuntimeFactTransition{}, false
	}
	input, ok := v.RuntimeFactLineageWitness(index, name, value)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), fact)
	foundDeclaration := false
	for _, declaration := range witness.Declarations {
		if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, fact) {
			foundDeclaration = true
			break
		}
	}
	if !foundDeclaration {
		witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{
			Statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact},
		})...)
	}
	foundDeclaration = false
	for _, declaration := range witness.Declarations {
		if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, name) {
			foundDeclaration = true
			break
		}
	}
	if !foundDeclaration {
		witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{
			Statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: name},
		})...)
	}
	witness.TerminalOutputDivisor = &input
	return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactSourceCallPreservation(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactTransition{}, false
	}
	summary, ok := v.effects[resolved[0].Target]
	if !ok || !runtimeFactPreservationArity(summary, resolved[0]) {
		return pklineage.RuntimeFactTransition{}, false
	}
	if assignment, assigned := flowcfg.CfgNodeIR(node).CachedAssignment(); assigned {
		target := assignment.Target.Name()
		if target == "" || runtimeFactPostTargetsOverlap(fact, target) {
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	if summary.Capability.HasGuardedCalls() {
		if site, bound := v.RuntimeFactBoundCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), resolved[0], flowcfg.CfgNodeSyntaxPolicy(node)); bound {
			site.BindProfile()
			guard := application.GraphicsReturnGuard(site)
			if family, key, valid := runtimeResourceFact(guard.Fact); valid {
				buffer := v.resourceOriginWitness(index, family, key, guard.Fact, flowvalue.Constant(0))
				witness := pklineage.RuntimeFactCallPreserveWitness{Site: site, Fact: fact, Buffer: &buffer}
				if pklineage.VerifyRuntimeFactCallPreservation(witness) {
					return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
				}
			}
		}
	}
	witness, ok := v.RuntimeFactCallPreserveTransition(node, fact)
	if !ok || witness.Site.Tail {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness.Site.BindProfile()
	if !pklineage.VerifyRuntimeFactCallPreservation(witness) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactGlobalIncrementReturnTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || !ir.NamePolicy().Equal(pkpolicy.NameVariables, assignment.Target.Name(), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactTransition{}, false
	}
	invocation := runtimeFactInvocationForNode(node, resolved[0])
	summary, ok := v.effects[invocation.Target]
	if !ok || len(summary.Globals) != 1 || !flowcertificate.RuntimeFactCertifiedSummary(summary) || summary.Capability == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	var global string
	for name := range summary.Globals {
		global = name
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, known := flowstate.LookupAbstractWriteFact(state, global)
	if !known || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	site.BindProfile()
	value, ok := pklineage.GlobalIncrementCallReturn(site, summary.Capability, summary.SourceRevision, global, flowcertificate.KernelProofValue(previous))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	cfg := graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	var transitions []pklineage.RuntimeFactTransition
	for i := 0; i < index; i++ {
		if transition, found := v.RuntimeFactLineageTransition(i, v.nodes[i], global); found {
			transitions = append(transitions, transition)
		}
	}
	input := &pklineage.RuntimeFactLineageWitness{CFG: cfg, Node: index, Fact: global, Value: flowcertificate.KernelProofValue(previous), Transitions: transitions}
	witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalIncrementResult, Capability: summary.Capability, Input: input}
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactGlobalIncrementTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, known := flowstate.LookupAbstractWriteFact(state, fact)
	if !known || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	var invocation flowcall.SummaryInvocation
	if node.RawStringAssignment {
		target, ok := flowcertificate.RawFormattedCallTarget(ir)
		if ok {
			invocation.Target = target
		} else {
			if target, conditional := flowcertificate.ConditionalRawFormattedCallTarget(ir); conditional {
				invocation.Target = target
			} else {
				resolved := v.invocations[node.Location()]
				if len(resolved) != 1 {
					return pklineage.RuntimeFactTransition{}, false
				}
				invocation = runtimeFactInvocationForNode(node, resolved[0])
			}
		}
	} else {
		resolved := v.invocations[node.Location()]
		if len(resolved) != 1 {
			return pklineage.RuntimeFactTransition{}, false
		}
		invocation = runtimeFactInvocationForNode(node, resolved[0])
	}
	summary, ok := v.effects[invocation.Target]
	if !ok || !flowcertificate.RuntimeFactCertifiedSummary(summary) || summary.Capability == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	site.BindProfile()
	before := flowcertificate.KernelProofValue(previous)
	value, ok := pklineage.GlobalIncrementCallPost(site, summary.Capability, summary.SourceRevision, fact, before)
	if !ok && summary.Globals[fact] {
		if assignment, found := ir.CachedAssignment(); found && assignment.Value.Parsed {
			if call, found := assignment.Value.Node(); found && call.Kind == model.ExprCall && call.Count == 1 {
				arena := assignment.Value.Arena
				arg := arena.ArgumentAt(int(call.Left))
				if arena.Contains(arg) {
					mutation := arena.NodeAt(arg)
					if mutation.Kind == model.ExprUnary && arena.Contains(mutation.Left) && arena.NodeAt(mutation.Left).Kind == model.ExprName {
						name := arena.SymbolValue(arena.NodeAt(mutation.Left).Symbol())
						if shape, found := v.proof.CertificateVariableShape(flowir.StatementFunctionOwner(ir), name); found {
							if value, valid := pklineage.GlobalIncrementCallPostMutating(site, summary.Capability, summary.SourceRevision, fact, before, shape); valid {
								witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Previous: before,
									Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalMutatingIncrement, Capability: summary.Capability, ActualShape: shape}
								return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
							}
						}
					}
				}
			}
		}
	}
	var conditional *pklineage.RuntimeFactLineageWitness
	if !ok {
		if !summary.Globals[fact] {
			return pklineage.RuntimeFactTransition{}, false
		}
		predicate, _, valid := pklineage.ConditionalFormattedCall(site)
		if !valid {
			return pklineage.RuntimeFactTransition{}, false
		}
		condition, found := state.LookupFact(flowstate.NewFactKey(predicate))
		if !found || !condition.IsConstant() {
			return pklineage.RuntimeFactTransition{}, false
		}
		cfg := graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		}
		var transitions []pklineage.RuntimeFactTransition
		for i := 0; i < index; i++ {
			if transition, found := v.RuntimeFactLineageTransition(i, v.nodes[i], predicate); found {
				transitions = append(transitions, transition)
			}
		}
		conditional = &pklineage.RuntimeFactLineageWitness{CFG: cfg, Node: index, Fact: predicate, Value: flowcertificate.KernelProofValue(condition), Transitions: transitions}
		value, ok = pklineage.GlobalIncrementCallPostConditional(site, summary.Capability, summary.SourceRevision, fact, before, conditional)
	}
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Previous: before,
		Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalIncrement, Capability: summary.Capability, Conditional: conditional}
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactRawFormattedCallTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	target, ok := flowcertificate.RawFormattedCallTarget(ir)
	if !ok {
		target, ok = flowcertificate.ConditionalRawFormattedCallTarget(ir)
		if !ok {
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	if _, reached := v.states.Reader(index); !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	invocation := flowcall.SummaryInvocation{Target: target}
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	site.BindProfile()
	predicate, nonzero, conditional := pklineage.ConditionalFormattedCall(site)
	if !conditional && !application.VerifyCallSite(site) {
		return pklineage.RuntimeFactTransition{}, false
	}
	var conditionWitness *pklineage.RuntimeFactLineageWitness
	if conditional {
		state, _ := v.states.Reader(index)
		condition, known := state.LookupFact(flowstate.NewFactKey(predicate))
		if !known || !condition.IsConstant() {
			return pklineage.RuntimeFactTransition{}, false
		}
		cfg := graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		}
		var transitions []pklineage.RuntimeFactTransition
		for i := range index {
			if transition, found := v.RuntimeFactLineageTransition(i, v.nodes[i], predicate); found {
				transitions = append(transitions, transition)
			}
		}
		conditionWitness = &pklineage.RuntimeFactLineageWitness{CFG: cfg, Node: index, Fact: predicate, Value: flowcertificate.KernelProofValue(condition), Transitions: transitions}
		if (condition.Min != 0) != nonzero {
			witness := pklineage.RuntimeFactCallPreserveWitness{Site: site, Fact: fact, Conditional: conditionWitness}
			if pklineage.VerifyRuntimeFactCallPreservation(witness) {
				return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
			}
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	summary, found := v.effects[target]
	if !found || !flowcertificate.RuntimeFactCertifiedSummary(summary) {
		return pklineage.RuntimeFactTransition{}, false
	}
	if post, ok := runtimeFactCertifiedCallPost(summary, invocation, fact); ok && post.global &&
		runtimeFactCallPostExclusive(summary, invocation, fact, post) {
		witness := pklineage.RuntimeFactCallWitness{
			Site: site, Fact: fact, Value: flowcertificate.KernelProofValue(post.value),
			Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobal, Conditional: conditionWitness,
		}
		for _, token := range summary.PostTokens {
			if token.CertifiesGlobal(target, fact, witness.Value) {
				witness.Post = token
				if pklineage.VerifyRuntimeFactCall(witness) {
					return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
				}
			}
		}
	}
	witness := pklineage.RuntimeFactCallPreserveWitness{Site: site, Fact: fact, Token: summary.PreservationToken, Revision: summary.SourceRevision}
	if pklineage.VerifyRuntimeFactCallPreservation(witness) {
		return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
	}
	return pklineage.RuntimeFactTransition{}, false
}
func nestedPrintIncrementTarget(node flowcfg.Node, fact string, policy pkpolicy.NamePolicy) bool {
	if !flowir.PrintValueCommand(node.Command()) {
		return false
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
	if len(operands) != 1 || !operands[0].Parsed || operands[0].Arena == nil {
		return false
	}
	arena := operands[0].Arena
	if !arena.Contains(operands[0].Expression) {
		return false
	}
	call := arena.NodeAt(operands[0].Expression)
	if call.Kind != model.ExprCall || call.Count != 1 || !policy.Equal(pkpolicy.NameFunctions, arena.SymbolValue(call.Symbol()), "ABS") {
		return false
	}
	args := arena.ArgSpan(call.Left, call.Count)
	if len(args) != 1 || !arena.Contains(args[0]) {
		return false
	}
	argument := arena.NodeAt(args[0])
	if argument.Kind != model.ExprUnary || !floweval.IsIncrementOperator(arena.SymbolValue(argument.Symbol())) {
		return false
	}
	if !arena.Contains(argument.Left) {
		return false
	}
	target := arena.NodeAt(argument.Left)
	return target.Kind == model.ExprName && policy.Equal(pkpolicy.NameVariables, arena.SymbolValue(target.Symbol()), fact)
}

func (v runtimeFactLineageVerifier) RuntimeFactCallLineageTransition(
	index int,
	node flowcfg.Node,
	name string,
	lineage runtimeFactCallDisposition,
) (pklineage.RuntimeFactTransition, bool) {
	if lineage == runtimeFactCallPreserves {
		witness, ok := v.RuntimeFactCallPreserveTransition(node, name)
		return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, ok
	}
	if lineage != runtimeFactCallProduces {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness, ok := v.RuntimeFactCallTransition(node, name)
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, ok
}

func (v runtimeFactLineageVerifier) RuntimeFactEffectTransition(
	index int,
	ir flowir.Statement,
	name string,
	effect model.RuntimeEffect,
) (pklineage.RuntimeFactTransition, bool) {
	if effect.Operation == model.RuntimeEffectNamedSetVar {
		if !flowvalue.ExactOrdinaryArrayFact(name) {
			return pklineage.RuntimeFactTransition{}, false
		}
		value, exact := floweval.ExactNamedSetterValue(ir.CachedOperands(), effect)
		if !exact || !value.Tracked() {
			return pklineage.RuntimeFactTransition{}, false
		}
		witness, ok := runtimeEffectFactWitness(v.proof, ir, effect, name, value, flowvalue.Unknown())
		if !ok {
			return pklineage.RuntimeFactTransition{}, false
		}
		return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
	}
	if effect.Operation != model.RuntimeEffectDirectAssignment {
		return pklineage.RuntimeFactTransition{}, false
	}
	value, previous, ok := v.RuntimeFactTransitionValue(index, ir)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness, ok := runtimeEffectFactWitness(v.proof, ir, effect, name, value, previous)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactMutationPreserveTransition(
	index int,
	ir flowir.Statement,
	fact string,
) (pklineage.RuntimeFactMutationPreserveWitness, bool) {
	if v.proof == nil {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	scalar := flowstate.ClassifyFactFamily(fact) == flowstate.FactScalar && !strings.HasPrefix(fact, "$")
	if !scalar && !flowvalue.ExactOrdinaryArrayFact(fact) {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	if v.CharacterDataFactAtStatement(ir, fact) {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	target := model.ActualOperand{}
	if assignment, ok := ir.CachedAssignment(); ok {
		target = floweval.ClassifyActual(assignment.Target)
	} else if increment, _ := ir.CachedIncrement(); increment.Parsed {
		target = floweval.ClassifyActual(increment)
	} else {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	if target.Kind == model.ActualName {
		target.Exact = true
	}
	canonical := runtimeFlowFactTargetFor(ir, target)
	if canonical == "" || canonical == fact {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	effect := model.RuntimeEffect{
		Statement: model.StatementID(ir.Index()), Family: model.RuntimeEffectVariable,
		Operation: model.RuntimeEffectDirectAssignment, Status: model.RuntimeEffectCertified, Target: target,
	}
	witness := pklineage.RuntimeFactMutationPreserveWitness{
		Source: v.proof.Source(ir), Fact: fact, Target: flowcertificate.RuntimeMutationTarget(target),
		Declarations: v.proof.Evidence.Declarations(effect), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
	}
	if target.Kind == model.ActualName && v.proof.Runtime.SystemNoTarget == model.TriDisabled {
		if state, reached := v.states.Reader(index); reached {
			if slot, character, known := flowstate.CharacterScalarTarget(state, target.Name); character && known && slot != fact &&
				storage.ParseFact(slot).Base == storage.ParseFact(fact).Base {
				if selector, found := state.LookupFact(flowstate.NewFactKey("TARGET")); found && selector.IsConstant() {
					if lineage, valid := v.RuntimeFactLineageWitness(index, "TARGET", selector); valid {
						witness.CharacterTarget = &lineage
					}
				}
			}
		}
	}
	if local, _, qualified := flowir.SplitQualifiedLocalName(target.Name); qualified &&
		(v.proof.NamePolicy.Equal(pkpolicy.NameVariables, local, "LOCAL") || v.proof.NamePolicy.Equal(pkpolicy.NameVariables, local, "LOCALS") ||
			v.proof.NamePolicy.Equal(pkpolicy.NameVariables, local, "ARG") || v.proof.NamePolicy.Equal(pkpolicy.NameVariables, local, "ARGS")) {
		if assignment, ok := ir.CachedAssignment(); ok && (assignment.Operator == "=" || assignment.Operator == "'=") {
			value := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil)
			if !value.Tracked() && assignment.Operator == "=" {
				value = floweval.RawAssignmentLiteral(ir)
			}
			if write, valid := runtimeEffectFactWitness(v.proof, ir, effect, canonical, value, flowvalue.Unknown()); valid {
				write.Authority, write.Profile = v.proof.CfgAuthority, v.proof.Profile
				write.FunctionIdentity, write.FunctionOwner = flowir.StatementFunctionIdentity(ir), flowir.StatementFunctionOwner(ir)
				witness.Write = &write
			}
		}
	}
	return witness, true
}

func (v runtimeFactLineageVerifier) RuntimeFactCallPreserveTransition(
	node flowcfg.Node,
	fact string,
) (pklineage.RuntimeFactCallPreserveWitness, bool) {
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactCallPreserveWitness{}, false
	}
	invocation := resolved[0]
	summary, ok := v.effects[invocation.Target]
	if !ok || !flowcertificate.RuntimeFactCertifiedSummary(summary) {
		return pklineage.RuntimeFactCallPreserveWitness{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactCallPreserveWitness{}, false
	}
	witness := pklineage.RuntimeFactCallPreserveWitness{
		Site: site, Fact: fact, Token: summary.PreservationToken, Revision: summary.SourceRevision,
	}
	return witness, true
}

func (v runtimeFactLineageVerifier) RuntimeFactCallTransition(
	node flowcfg.Node,
	fact string,
) (pklineage.RuntimeFactCallWitness, bool) {
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	invocation := runtimeFactInvocationForNode(node, resolved[0])
	summary, ok := v.effects[invocation.Target]
	if ok {
		if witness, certified := v.runtimeStaticPrivatePost(node, invocation, summary, fact); certified {
			return witness, true
		}
		if witness, certified := runtimeFactGlobalFormalPost(node, invocation, summary, fact, flowvalue.Value{}); certified {
			return witness, true
		}
	}
	resourceCertified := runtimeFactResourceCallCertified(node, invocation, summary, fact)
	if !ok || !runtimeFactCertifiedCall(node, invocation, summary) && !resourceCertified {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	post, ok := runtimeFactCertifiedCallPost(summary, invocation, fact)
	if !ok || !runtimeFactCallPostExclusive(summary, invocation, fact, post) {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	witness := pklineage.RuntimeFactCallWitness{
		Site: site, Fact: fact, Value: flowcertificate.KernelProofValue(post.value), Revision: summary.SourceRevision,
		Parameter: post.ref, Suffix: post.suffix,
	}
	if invocation.Optional {
		if !runtimeFactOptionalPostStateAuthenticated(node, invocation, summary) {
			return pklineage.RuntimeFactCallWitness{}, false
		}
		witness.OptionalPresence = &pklineage.OptionalCallPresenceWitness{
			Target: invocation.Target, Capability: summary.Capability, Revision: summary.SourceRevision,
		}
	}
	for _, token := range summary.PostTokens {
		switch {
		case post.global && token.CertifiesGlobal(invocation.Target, fact, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostGlobal
		case post.refElement && token.CertifiesRefElement(invocation.Target, post.ref, post.suffix, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostRefElement
		case post.ref >= 0 && token.CertifiesRef(invocation.Target, post.ref, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostRef
		case post.resource && token.CertifiesResource(invocation.Target, fact, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostResource
		case fact == "CHARANUM" && token.CertifiesCharacterCount(invocation.Target, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostCharacterCount
		default:
			continue
		}
		witness.Post = token
		return witness, true
	}
	return pklineage.RuntimeFactCallWitness{}, false
}

func runtimeFactResourceCallCertified(
	node flowcfg.Node,
	invocation flowcall.SummaryInvocation,
	summary flowcall.Summary,
	fact string,
) bool {
	post, ok := runtimeFactCertifiedCallPost(summary, invocation, fact)
	return ok && post.resource && (!invocation.Optional || runtimeFactOptionalPostStateAuthenticated(node, invocation, summary)) &&
		runtimeFactCallPostExclusive(summary, invocation, fact, post)
}

func (v runtimeFactLineageVerifier) RuntimeFactTransitionValue(
	index int,
	ir flowir.Statement,
) (flowvalue.Value, flowvalue.Value, bool) {
	if v.nodes[index].RawStringAssignment {
		value := floweval.RawAssignmentLiteral(ir)
		return value, flowvalue.Unknown(), value.Tracked()
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		if assignment.Operator == "=" || assignment.Operator == "'=" {
			value := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil)
			return value, flowvalue.Unknown(), value.Tracked()
		}
		previous, ok := v.RuntimeFactTransitionPrevious(index, ir)
		if !ok {
			return flowvalue.Unknown(), previous, false
		}
		value := runtimeFactCompoundValue(assignment, previous)
		return value, previous, value.Tracked()
	}
	_, delta := ir.CachedIncrement()
	if delta == 0 {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	previous, ok := v.RuntimeFactTransitionPrevious(index, ir)
	if !ok {
		return flowvalue.Unknown(), previous, false
	}
	value := floweval.EvalAbstractBinary("+", previous, flowvalue.Constant(delta))
	return value, previous, value.Tracked()
}

func (v runtimeFactLineageVerifier) RuntimeFactTransitionPrevious(index int, ir flowir.Statement) (flowvalue.Value, bool) {
	state, reached := v.states.Reader(index)
	if !reached {
		return flowvalue.Unknown(), false
	}
	target := ""
	if assignment, ok := ir.CachedAssignment(); ok {
		actual := floweval.ClassifyActual(assignment.Target)
		if actual.Kind == model.ActualName {
			actual.Exact = true
		}
		target = runtimeFlowFactTargetFor(ir, actual)
	} else if increment, _ := ir.CachedIncrement(); increment.Parsed {
		actual := floweval.ClassifyActual(increment)
		if actual.Kind == model.ActualName {
			actual.Exact = true
		}
		target = runtimeFlowFactTargetFor(ir, actual)
	}
	_, previous, found := v.writeOrigin(ir, state, target)
	return previous, found && previous.Tracked()
}

func (v runtimeFactLineageVerifier) writeOrigin(ir flowir.Statement, state flowstate.Reader, name string) (string, flowvalue.Value, bool) {
	key, value, ok := flowstate.LookupWriteOrigin(state, name)
	if ok && key.Name != name {
		ok = v.proof != nil && v.proof.CfgAuthority != nil && v.proof.CfgAuthority.OrdinaryZeroAlias(flowir.StatementFunctionIdentity(ir), name, key.Name)
	}
	return key.Name, value, ok
}

func runtimeFactCompoundValue(assignment flowir.AssignmentIR, previous flowvalue.Value) flowvalue.Value {
	if len(assignment.Operator) < 2 || assignment.Operator[len(assignment.Operator)-1] != '=' {
		return flowvalue.Unknown()
	}
	right := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil)
	if !right.Tracked() {
		return flowvalue.Unknown()
	}
	return floweval.EvalAbstractBinary(assignment.Operator[:len(assignment.Operator)-1], previous, right)
}

func (v runtimeFactLineageVerifier) NamedSetterPreserves(ir flowir.Statement, fact string) bool {
	if v.proof == nil {
		return false
	}
	statement := model.StatementID(ir.Index())
	for current, effect := range v.proof.Effects {
		if current.Statement != statement || current.Family != model.RuntimeEffectNamedVariable ||
			effect.Status != model.RuntimeEffectCertified || effect.Operation != model.RuntimeEffectNamedSetVar {
			continue
		}
		target := runtimeFlowFactTargetFor(ir, effect.Target)
		return target != "" && target != fact
	}
	return false
}

func runtimeFactOriginBarrier(node flowcfg.Node) bool {
	st := node.Statement()
	calls := flowcfg.CfgNodeIR(node).MetadataEvaluatedCallNames()
	if abstractProofBoundary(st) || floweval.IsCallLike(st, calls) && !namedVariableReadsOnly(calls) {
		return true
	}
	switch node.Command() {
	case "FOR", "NEXT", "REPEAT", "REND", "WHILE", "WEND", "DO", "LOOP", "GOTO", "JUMP", "RETURN", "RETURNF":
		return true
	}
	return false
}

func namedVariableReadsOnly(calls []string) bool {
	if len(calls) == 0 {
		return false
	}
	for _, call := range calls {
		if name := flowir.Key(call); name != "GETVAR" && name != "GETVARS" {
			return false
		}
	}
	return true
}
