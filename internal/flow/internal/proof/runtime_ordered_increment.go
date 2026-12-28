package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type orderedIncrementCacheEntry struct {
	proof          *flowcertificate.SourceAuthorities
	authority      *graph.CFGAuthority
	shadow         *proofsource.FunctionShadowAuthority
	source         string
	identity       string
	nameRevision   string
	syntaxRevision string
	previous       pklineage.Value
	transition     pklineage.RuntimeFactTransition
	verified       bool
}

func (v runtimeFactLineageVerifier) RuntimeFactOrderedIncrementTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil || v.proof.FunctionShadowAuthority == nil ||
		flowstate.ClassifyFactFamily(fact) != flowstate.FactScalar || strings.ContainsAny(fact, ":@$") {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	source := v.proof.Source(ir)
	if !strings.Contains(source, "++") && !strings.Contains(source, "--") || !strings.Contains(strings.ToUpper(source), strings.ToUpper(fact)) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return v.verifyOrderedIncrement(index, node, fact, ir, source)
}

func (v runtimeFactLineageVerifier) verifyOrderedIncrement(index int, node flowcfg.Node, fact string, ir flowir.Statement, source string) (result pklineage.RuntimeFactTransition, verified bool) {
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	authority := v.proof.CfgAuthority
	cacheable := true
	if v.lineage != nil && authority.Valid() && authority.Catalog() != nil && authority.Catalog().HasPrivateSnapshot() &&
		v.proof.FunctionShadowAuthority.ValidFor(v.proof.NamePolicy) {
		cache := v.lineage.fact(fact)
		entry := orderedIncrementCacheEntry{proof: v.proof, authority: authority, shadow: v.proof.FunctionShadowAuthority,
			source: source, identity: flowir.StatementFunctionIdentity(ir), nameRevision: v.proof.NamePolicy.Revision(),
			syntaxRevision: v.proof.SyntaxPolicy.Revision(), previous: flowcertificate.KernelProofValue(previous)}
		if cached, ok := cache.orderedIncrements[index]; ok && cached.proof == entry.proof && cached.authority == entry.authority &&
			cached.shadow == entry.shadow && cached.source == entry.source && cached.identity == entry.identity &&
			cached.nameRevision == entry.nameRevision && cached.syntaxRevision == entry.syntaxRevision && cached.previous == entry.previous &&
			(cached.verified || len(v.lineage.activeFacts) == 0) {
			return cached.transition, cached.verified
		}
		defer func() {
			if !cacheable || !verified && len(v.lineage.activeFacts) != 0 {
				return
			}
			if cache.orderedIncrements == nil {
				cache.orderedIncrements = make(map[int]orderedIncrementCacheEntry)
			}
			entry.transition, entry.verified = result, verified
			cache.orderedIncrements[index] = entry
		}()
	}
	if !batchMayIncrementFact(ir, fact, v.proof.NamePolicy) {
		return pklineage.RuntimeFactTransition{}, false
	}
	statement := pklineage.RuntimeStatementPreservationWitness{
		Source: source, Fact: fact, NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		Profile: v.proof.Profile, Authority: v.proof.CfgAuthority, FunctionShadowAuthority: v.proof.FunctionShadowAuthority,
	}
	effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact}}
	statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	if assignment, assigned := ir.CachedAssignment(); assigned {
		actual := floweval.ClassifyActual(assignment.Target)
		if actual.Kind != model.ActualName && actual.Kind != model.ActualElement || actual.Name == "" {
			return pklineage.RuntimeFactTransition{}, false
		}
		if !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, actual.Name, fact) {
			effect.Target = actual
			statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
		}
	} else if node.Command() == "POWER" {
		operands := cfgNodeAllOperands(node)
		if len(operands) != 3 {
			return pklineage.RuntimeFactTransition{}, false
		}
		actual := floweval.ClassifyActual(operands[0])
		if actual.Kind != model.ActualName || actual.Name == "" {
			return pklineage.RuntimeFactTransition{}, false
		}
		effect.Target = actual
		statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	}
	cfg := pklineage.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	nested := &pklineage.RuntimeNestedIncrementWitness{Statement: statement, SourceCFG: &cfg, SourceNode: index}
	var dataTableNext *pklineage.Value
	if node.Command() == "DT_COLUMN_OPTIONS" {
		context := abstractCheckContext{nodes: v.nodes, edges: v.edges, states: v.states, initial: v.initial,
			effects: v.effects, invocations: v.invocations, runtimeProof: v.proof, functionName: flowir.StatementFunctionOwner(ir),
			namePolicy: v.proof.NamePolicy, authority: &v, dataTableOptionsCache: &dataTableOptionsVerifierCache{}}
		column, ok := context.dataTableOptionsColumnProof(index, node, state)
		if !ok {
			return pklineage.RuntimeFactTransition{}, false
		}
		args := cfgNodeAllOperands(node)
		defaults := make([]pkclaims.ExprCertificate, 0, (len(args)-2)/2)
		for i := 3; i < len(args); i += 2 {
			operand := args[i]
			if !operand.Parsed {
				return pklineage.RuntimeFactTransition{}, false
			}
			expression := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
			if !v.VerifyNamedVariableReads(index, expression, state) {
				return pklineage.RuntimeFactTransition{}, false
			}
			certificate := floweval.BuildProofCertificateWithOwner(expression, state, flowir.StatementFunctionOwner(ir))
			// The transition verifies the target's incoming lineage when it is consumed.
			if verified, _ := v.VerifyCertificateOrigins(index, certificate, fact); !verified {
				return pklineage.RuntimeFactTransition{}, false
			}
			defaults = append(defaults, context.printOperandCertificate(node, operand, state))
		}
		proof, next, ok := pkclaims.CertifyDataTableOptionsColumn(column.certificate, column.at, column.owner,
			uint32(ir.Index()), column.table, column.column, defaults, fact, flowcertificate.KernelProofValue(previous), column.reduced, column.verifier)
		if !ok {
			return pklineage.RuntimeFactTransition{}, false
		}
		nested.DataTable = &proof
		dataTableNext = &next
	}
	witness := pklineage.RuntimeFactWitness{
		Kind: pklineage.RuntimeFactNestedIncrement, Source: source, Fact: fact, Target: fact,
		Previous:         flowcertificate.KernelProofValue(previous),
		FunctionIdentity: flowir.StatementFunctionIdentity(ir), FunctionOwner: flowir.StatementFunctionOwner(ir),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		NestedIncrement: nested,
	}
	if dataTableNext != nil {
		witness.Value = *dataTableNext
		if pklineage.VerifyRuntimeFact(witness) {
			return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
		}
		return pklineage.RuntimeFactTransition{}, false
	}
	if next, ok := compoundSelfIncrementValue(ir, fact, previous.Min, v.proof.NamePolicy); ok {
		witness.Value = flowcertificate.KernelProofValue(flowvalue.Constant(next))
		if pklineage.VerifyRuntimeFact(witness) {
			return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
		}
	}
	if assignment, assigned := ir.CachedAssignment(); assigned && assignment.Operator != "=" && assignment.Target.Array {
		for _, delta := range []int{-2, 2} {
			next, ok := flowir.AddChecked(previous.Min, delta)
			if !ok {
				continue
			}
			witness.Value = flowcertificate.KernelProofValue(flowvalue.Constant(next))
			if pklineage.VerifyRuntimeFact(witness) {
				return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
			}
		}
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
	if assignment, assigned := ir.CachedAssignment(); assigned {
		operands = []flowir.OperandIR{assignment.Value}
	} else if node.Command() == "IF" || node.Command() == "ELSEIF" || node.Command() == "SIF" {
		operands = []flowir.OperandIR{ir.CachedExpression()}
	}
	if len(operands) == 1 && operands[0].Parsed {
		var clone flowstate.State
		if original, ok := state.(flowstate.State); ok {
			clone = original.CloneAbstractState()
		} else {
			values := flowvalue.Env{}
			state.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
				values[key.Name] = value
				return true
			})
			clone = floweval.MapStateView{Values: values, NamePolicy: v.proof.NamePolicy}
		}
		operand := operands[0]
		floweval.EvalAbstractStateID(operand.Arena, operand.Expression, floweval.Context{Reader: clone, Editor: clone, NamePolicy: v.proof.NamePolicy})
		if next, ok := clone.LookupFact(flowstate.NewFactKey(fact)); ok && next.IsConstant() {
			witness.Value = flowcertificate.KernelProofValue(next)
			if pklineage.VerifyRuntimeFact(witness) {
				return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
			}
			if v.lineage == nil {
				v.lineage = &runtimeLineageScratch{}
			}
			if v.lineage.reads == nil {
				v.lineage.reads = pklineage.NewRuntimeFactReads(cfg, func(at int, fact string) (pklineage.RuntimeFactTransition, bool) {
					return v.RuntimeFactLineageTransition(at, v.nodes[at], fact)
				})
			}
			owner := flowir.StatementFunctionOwner(ir)
			certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
				flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, state, operand.Source(),
				flowcertificate.SummaryDeclarationSource{Authority: v.proof, Owner: owner, Statement: model.StatementID(ir.Index())}, owner)
			cacheable = false
			if v.lineage.reads.BindOrderedEffect(&witness, index, uint32(ir.Index()), flowcertificate.KernelProofCertificate(certificate)) && pklineage.VerifyRuntimeFact(witness) {
				return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
			}
		}
	}

	increments := strings.Count(source, "++")
	decrements := strings.Count(source, "--")
	for delta := -decrements; delta <= increments; delta++ {
		next, ok := flowir.AddChecked(previous.Min, delta)
		if !ok {
			continue
		}
		witness.Value = flowcertificate.KernelProofValue(flowvalue.Constant(next))
		if pklineage.VerifyRuntimeFact(witness) {
			return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
		}
	}
	return pklineage.RuntimeFactTransition{}, false
}

func compoundSelfIncrementValue(ir flowir.Statement, fact string, previous int, policy pkpolicy.NamePolicy) (int, bool) {
	assignment, assigned := ir.CachedAssignment()
	if !assigned || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return 0, false
	}
	plan := contracts.AssignmentFor(assignment.Operator)
	target, ok := assignment.Target.Node()
	if !plan.Valid || plan.Binary == "" || !ok || target.Kind != model.ExprName ||
		!policy.Equal(pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()), fact) {
		return 0, false
	}
	rhs, ok := assignment.Value.Node()
	if !ok || rhs.Kind != model.ExprUnary || !assignment.Value.Arena.Contains(rhs.Left) {
		return 0, false
	}
	increment := assignment.Value.Arena.SymbolValue(rhs.Symbol())
	operand := assignment.Value.Arena.NodeAt(rhs.Left)
	if !floweval.IsIncrementOperator(increment) || operand.Kind != model.ExprName ||
		!policy.Equal(pkpolicy.NameVariables, assignment.Value.Arena.SymbolValue(operand.Symbol()), fact) {
		return 0, false
	}
	delta := 1
	if strings.HasPrefix(increment, "--") {
		delta = -1
	}
	incremented, valid := flowir.AddChecked(previous, delta)
	if !valid {
		return 0, false
	}
	value := incremented
	if strings.HasSuffix(increment, "post") {
		value = previous
	}
	if contracts.BinaryFor(plan.Binary).DivisorFirst {
		previous = incremented
	}
	return pkvalue.IntBinary(plan.Binary, previous, value)
}

func batchMayIncrementFact(ir flowir.Statement, fact string, policy pkpolicy.NamePolicy) bool {
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || assignment.Value.Parsed {
		return true
	}
	parts := flowir.SplitArguments(assignment.Value.Source())
	if len(parts) < 2 {
		return true
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = policy
	for _, part := range parts {
		operand := flowir.NewOperandIRIn(arena, part)
		if !operand.Parsed || expressionMayIncrementFact(arena, operand.Expression, fact, policy) {
			return true
		}
	}
	return false
}

func expressionMayIncrementFact(arena *flowir.Arena, id model.ExprID, fact string, policy pkpolicy.NamePolicy) bool {
	if !arena.Contains(id) {
		return true
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return false
	case model.ExprString:
		return node.FormattedDynamic()
	case model.ExprUnary:
		if floweval.IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
			if !arena.Contains(node.Left) {
				return true
			}
			target := arena.NodeAt(node.Left)
			return target.Kind != model.ExprName || policy.Equal(pkpolicy.NameVariables, arena.SymbolValue(target.Symbol()), fact)
		}
		return expressionMayIncrementFact(arena, node.Left, fact, policy)
	case model.ExprBinary:
		return expressionMayIncrementFact(arena, node.Left, fact, policy) || expressionMayIncrementFact(arena, node.Right, fact, policy)
	case model.ExprConditional:
		return expressionMayIncrementFact(arena, node.Left, fact, policy) || expressionMayIncrementFact(arena, node.Right, fact, policy) ||
			expressionMayIncrementFact(arena, node.Third, fact, policy)
	case model.ExprCall, model.ExprArray:
		for _, argument := range arena.ArgSpan(node.Left, node.Count) {
			if expressionMayIncrementFact(arena, argument, fact, policy) {
				return true
			}
		}
		return false
	default:
		return true
	}
}
