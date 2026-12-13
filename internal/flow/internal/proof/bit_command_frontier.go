package proof

import (
	"fmt"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (f *diagnosticCommandFrontier) bitTargetCannotComplete(target flowir.OperandIR, state *sequentialDiagnosticState) bool {
	node, ok := target.Node()
	if !ok {
		return true
	}
	if node.Kind == model.ExprName {
		name := flowcertificate.ScopedVariableName(state, f.context.namePolicy, target.Arena.SymbolValue(node.Symbol()))
		if _, character := flowstate.DeclaredCharacterArrayRank(state, name); character {
			return !f.bitCharacterTargetValid(state)
		}
		return false
	}
	if node.Kind != model.ExprArray || f.context.runtimeProof == nil {
		return true
	}
	name := flowcertificate.ScopedVariableName(state, f.context.namePolicy, target.Arena.SymbolValue(node.Symbol()))
	declaration, ok := f.context.runtimeProof.SummaryArrayDeclaration(f.context.functionName, name)
	if !ok || !proofsource.CertifiesArrayAggregateDeclaration(declaration, f.context.namePolicy) {
		return true
	}
	dimensions := declaration.Dimensions
	selectors := target.Arena.ArgSpan(node.Left, node.Count)
	if declaration.CharacterData {
		count, known := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		if !known || !count.IsConstant() || !f.context.FactLineage().VerifyOrigin(f.at, "CHARANUM", count) {
			return true
		}
		if len(selectors) == len(dimensions) {
			if !f.bitCharacterTargetValid(state) {
				return true
			}
		} else if len(selectors) == len(dimensions)+1 {
			dimensions = append([]int{count.Min}, dimensions...)
		}
	}
	if len(dimensions) != len(selectors) {
		return true
	}
	for i, selector := range selectors {
		value := floweval.EvalAbstractStateID(target.Arena, selector, floweval.Context{Reader: state, Memo: state.memo})
		if !value.Known() || value.Min < 0 || value.Max >= dimensions[i] {
			return true
		}
	}
	return false
}

func (f *diagnosticCommandFrontier) bitCharacterTargetValid(state *sequentialDiagnosticState) bool {
	target, targetKnown := state.LookupFact(flowstate.NewFactKey("TARGET"))
	count, countKnown := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	return targetKnown && countKnown && target.IsConstant() && count.IsConstant() &&
		target.Min >= 0 && target.Min < count.Min &&
		f.context.FactLineage().VerifyOrigin(f.at, "TARGET", target) &&
		f.context.FactLineage().VerifyOrigin(f.at, "CHARANUM", count)
}

func (c abstractCheckContext) checkBitTargetReevaluation(at int, node flowcfg.Node, state flowstate.Reader, dimensions map[string][]int) {
	command := node.Command()
	if command != "SETBIT" && command != "CLEARBIT" && command != "INVERTBIT" || c.runtimeProof == nil ||
		!verifiedNodeReachable(c.verifyReachable, at) || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
		return
	}
	ir := flowcfg.CfgNodeIR(node)
	args := ir.CachedOperands().Slice()
	if len(args) < 2 {
		return
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprArray || target.Count != 1 {
		return
	}
	indexID := args[0].Arena.ArgumentAt(int(target.Left))
	index := args[0].Arena.NodeAt(indexID)
	if index.Kind != model.ExprUnary || !floweval.IsIncrementOperator(args[0].Arena.SymbolValue(index.Symbol())) ||
		!args[0].Arena.Contains(index.Left) || args[0].Arena.NodeAt(index.Left).Kind != model.ExprName {
		return
	}
	for _, bit := range args[1:] {
		ref := flowir.ExprRef{Arena: bit.Arena, ID: bit.Expression}
		if !bit.Parsed || !c.FactLineage().VerifyExpression(at, ref) {
			return
		}
		value := floweval.EvalAbstractStateID(bit.Arena, bit.Expression, floweval.Context{Reader: state})
		if !value.IsConstant() {
			return
		}
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, args[0].Arena.SymbolValue(target.Symbol()))
	dims := dimensions[name]
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || declaration.CharacterData || len(dims) != 1 || dims[0] <= 0 ||
		!proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
		return
	}
	indexRef := flowir.ExprRef{Arena: args[0].Arena, ID: indexID}
	initialRef := flowir.ExprRef{Arena: args[0].Arena, ID: index.Left}
	if !c.FactLineage().VerifyExpression(at, initialRef) {
		return
	}
	value := floweval.EvalAbstractStateID(args[0].Arena, indexID, floweval.Context{Reader: state})
	if !value.IsConstant() {
		return
	}
	delta := 1
	switch args[0].Arena.SymbolValue(index.Symbol()) {
	case "--", "--post":
		delta = -1
	}
	for ordinal := 1; ordinal <= 2*(len(args)-1); ordinal++ {
		if value.Min < 0 || value.Min >= dims[0] {
			c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofOutOfBounds)
			addSemanticProofClaim(c.result, node.Location(), proofClaim{
				kind: flowreport.ProofOutOfBounds, value: value, limit: dims[0],
				expression: indexRef, expressionSource: flowir.ExpressionSourceID(args[0].Arena, indexID),
				evaluation: flowir.ExprRef{Arena: args[0].Arena, ID: args[0].Expression}, evaluationSource: args[0].Source(),
				state: state, summaryOwner: c.functionName, statement: model.StatementID(ir.Index()),
				arrayName: name, dimension: 0, arrayDimension: 0, arrayEvidence: declaration,
				arrayCatalog: c.runtimeProof.VariableSizeCatalog, bitTargetOrdinal: ordinal, bitTargetOperands: args[1:],
				severity: flowreport.Warn, code: "ERA138",
				message:   fmt.Sprintf("index %d is outside %s dimension 1 size %d", value.Min, name, dims[0]),
				proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(value),
			})
			return
		}
		next, valid := flowir.AddChecked(value.Min, delta)
		if !valid {
			return
		}
		value = flowvalue.Constant(next)
	}
}

func bitOperandIndependent(operand flowir.OperandIR, state flowstate.Reader, target string) bool {
	if !operand.Parsed || operand.Arena == nil {
		return false
	}
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !operand.Arena.Contains(id) {
			return false
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprName:
			name := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(node.Symbol()))
			_, ref := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + name))
			return name != target && !ref
		case model.ExprUnary:
			return !floweval.IsIncrementOperator(operand.Arena.SymbolValue(node.Symbol())) && visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) && visit(node.Right) && visit(node.Third)
		}
		return false
	}
	return visit(operand.Expression)
}

type bitDivisionPrefix struct {
	target, selector, fault flowir.OperandIR
	bits                    []flowir.OperandIR
	initial                 flowstate.Reader
	ordinal, limit          int
	array                   string
	declaration             proofsource.ArrayDeclarationWitness
	catalog                 pkclaims.VariableSizeCatalog
}

func (c abstractCheckContext) bitDivisionPrefix(node flowcfg.Node, faultIndex int) *bitDivisionPrefix {
	if c.runtimeProof == nil || faultIndex < 2 {
		return nil
	}
	ir := flowcfg.CfgNodeIR(node)
	args := ir.CachedOperands().Slice()
	if faultIndex >= len(args) || len(args) < 3 {
		return nil
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprArray || target.Count != 1 {
		return nil
	}
	selectorID := args[0].Arena.ArgumentAt(int(target.Left))
	selector := args[0].Subexpression(selectorID)
	update, ok := selector.Node()
	if !ok || update.Kind != model.ExprUnary || !floweval.IsIncrementOperator(selector.Arena.SymbolValue(update.Symbol())) ||
		!selector.Arena.Contains(update.Left) || selector.Arena.NodeAt(update.Left).Kind != model.ExprName {
		return nil
	}
	at := -1
	for i, candidate := range c.nodes {
		if flowcfg.CfgNodeIR(candidate).Index() == ir.Index() && candidate.Source == node.Source && candidate.SourceIndex == node.SourceIndex {
			at = i
			break
		}
	}
	if at < 0 {
		return nil
	}
	initial, reached := c.states.Reader(at)
	if !reached {
		return nil
	}
	array := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, args[0].Arena.SymbolValue(target.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, array)
	if !ok || declaration.CharacterData || len(declaration.Dimensions) != 1 || declaration.Dimensions[0] < 1 ||
		!proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
		return nil
	}
	indexRef := flowir.ExprRef{Arena: selector.Arena, ID: update.Left}
	faultRef := flowir.ExprRef{Arena: args[faultIndex].Arena, ID: args[faultIndex].Expression}
	if !c.FactLineage().VerifyExpression(at, indexRef) || !c.FactLineage().VerifyExpression(at, faultRef) ||
		!bitOperandIndependent(args[faultIndex], initial, array) {
		return nil
	}
	for _, bit := range args[1:faultIndex] {
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: bit.Arena, ID: bit.Expression}) {
			return nil
		}
	}
	return &bitDivisionPrefix{
		target: args[0], selector: selector, fault: args[faultIndex], bits: args[1:], initial: initial,
		ordinal: 2 * (faultIndex - 1), limit: declaration.Dimensions[0], array: array,
		declaration: declaration, catalog: c.runtimeProof.VariableSizeCatalog,
	}
}

func verifyBitDivisionPrefix(claim proofClaim) bool {
	prefix := claim.bitDivisionPrefix
	if prefix == nil || prefix.initial == nil {
		return false
	}
	certificate := func(operand flowir.OperandIR) pkexpr.ExprCertificate {
		return flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, prefix.initial, operand.Source(), claim.summaryDeclarations, claim.summaryOwner))
	}
	target, selector := certificate(prefix.target), certificate(prefix.selector)
	bits := make([]pkexpr.ExprCertificate, len(prefix.bits))
	for i, bit := range prefix.bits {
		bits[i] = certificate(bit)
	}
	last, valid := pkclaims.CertifiesBitTargetReevaluation(target, selector, bits, uint32(claim.statement), prefix.ordinal, prefix.limit, prefix.array)
	if !valid || !last.Constant() || last.Min < 0 || last.Min >= prefix.limit {
		return false
	}
	witness := pkclaims.ArrayIndexWitness{Array: prefix.array, Index: selector}
	if !pkclaims.CertifiesEvaluatedArrayIndexWithDeclaration(target, witness, prefix.declaration, false, prefix.catalog, 0, prefix.limit) {
		return false
	}
	update := selector.Nodes[selector.Root]
	name := selector.Nodes[update.Left].Symbol
	post := last.Min
	if update.Symbol == "++post" || update.Symbol == "--post" {
		delta := 1
		if update.Symbol == "--post" {
			delta = -1
		}
		var ok bool
		post, ok = flowir.AddChecked(post, delta)
		if !ok {
			return false
		}
	}
	derived, found := flowstate.LookupAbstractWriteFact(claim.state, name)
	if !found || !derived.IsConstant() || derived.Min != post {
		return false
	}
	return bitOperandFactsUnchanged(prefix.fault, prefix.initial, claim.state, name)
}

func bitOperandFactsUnchanged(operand flowir.OperandIR, initial, after flowstate.Reader, changed string) bool {
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !operand.Arena.Contains(id) {
			return false
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprName:
			name := flowcertificate.ScopedVariableName(initial, flowstate.ReaderIdentifierPolicy(initial), operand.Arena.SymbolValue(node.Symbol()))
			if name == changed {
				return true
			}
			before, found := flowstate.LookupAbstractWriteFact(initial, name)
			current, present := flowstate.LookupAbstractWriteFact(after, name)
			return found && present && flowvalue.SameProofValue(before, current)
		case model.ExprUnary:
			return !floweval.IsIncrementOperator(operand.Arena.SymbolValue(node.Symbol())) && visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) && visit(node.Right) && visit(node.Third)
		}
		return false
	}
	return operand.Parsed && operand.Arena != nil && visit(operand.Expression)
}
