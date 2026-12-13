package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (c abstractCheckContext) printConstructionRejected(node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	if c.runtimeProof == nil || !outputOperandConstructionChecked(node.Command()) {
		return false
	}
	for _, operand := range operands {
		if !operand.Parsed {
			return false
		}
		if c.operandConstructionRejected(node, operand, state) {
			return true
		}
	}
	return c.orderedOperandConstructionRejected(node, operands, state)
}

func outputOperandConstructionChecked(command string) bool {
	command = strings.TrimPrefix(flowir.Key(command), "DEBUG")
	switch command {
	case "CLEARLINE", "TWAIT", "REUSELASTLINE":
		return true
	}
	return flowir.PrintValueCommand(command) || flowir.PrintStringExpressionCommand(command)
}

func (c abstractCheckContext) operandConstructionRejected(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed {
		return false
	}
	if c.xmlGetOutputConstructionRejected(node, operand, state) {
		return true
	}
	source := operand.Source()
	if strings.Contains(source, `@"`) && (c.invalidFormattedOperand(operand) || c.formattedSourceTypeRejected(node, source, state, false)) {
		return true
	}
	if !strings.Contains(source, "(") {
		return false
	}
	engine := floweval.ResourceContractEngine(state)
	invalid := false
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		name := flowir.FunctionReferenceName(c.namePolicy, operand.Arena.SymbolValue(call.Symbol()))
		spec, known := flowir.BuiltinSpecForPolicy(c.namePolicy, name)
		if !known || spec.Kind&contracts.BuiltinMethod == 0 || !floweval.BuiltinAvailableInState(name, state) ||
			flowcertificate.AbstractBuiltinShadowed(state, name) || flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) {
			return
		}
		args := operand.Arena.ArgSpan(call.Left, call.Count)
		sources := make([]string, len(args))
		arguments := make([]model.Argument, len(args))
		for i, id := range args {
			sources[i] = flowir.ExpressionSourceID(operand.Arena, id)
			arguments[i].Source = sources[i]
			arguments[i].ValueString, arguments[i].ValueKnown = c.formattedOperandStringType(operand.Subexpression(id), state, 0, node)
		}
		contract := spec.MethodContractForEngine(engine)
		issues, proceed, countOnly := contracts.CheckBuiltinMethodShape(model.Location{}, name, sources, contract, spec.CountContractsForEngine(engine))
		invalid = invalid || len(issues) != 0
		if proceed && countOnly {
			if counted, ok := contracts.CountMethodContract(name, len(args)); ok {
				contract = &counted
			} else {
				contract = nil
			}
		}
		if proceed && contract != nil && len(contracts.CheckBuiltinMethodTypes(model.Location{}, name, arguments, *contract, name == "RAND")) != 0 {
			invalid = true
		}
	})
	return invalid
}

func needsPrintOperandFrontier(node flowcfg.Node, operands []flowir.OperandIR) bool {
	if !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) || len(operands) < 2 {
		return false
	}
	policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
	syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
	for _, operand := range operands {
		if !operand.Parsed || printExpressionHasBoundary(operand.Arena, operand.Expression, syntax, 0) {
			return true
		}
	}
	return false
}

func printExpressionHasBoundary(arena *flowir.Arena, root model.ExprID, syntax model.SyntaxPolicy, depth int) bool {
	if arena == nil || !arena.Contains(root) || depth >= 32 {
		return true
	}
	stack := []model.ExprID{root}
	for len(stack) != 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !arena.Contains(id) {
			return true
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprArray:
			return true
		case model.ExprUnary:
			stack = append(stack, node.Left)
		case model.ExprBinary:
			op := arena.SymbolValue(node.Symbol())
			if op == "/" || op == "%" {
				return true
			}
			stack = append(stack, node.Left, node.Right)
		case model.ExprConditional:
			stack = append(stack, node.Left, node.Right, node.Third)
		case model.ExprCall:
			if isCharacterAggregate(flowir.Key(arena.SymbolValue(node.Symbol()))) {
				return true
			}
			stack = append(stack, arena.ArgSpan(node.Left, node.Count)...)
		case model.ExprString:
			if node.FormattedDynamic() {
				if node.FormattedSource() == 0 {
					return true
				}
				scratch := flowir.AcquireExpressionScratch()
				scratch.NamePolicy = arena.ArenaPolicy()
				boundary := false
				model.WalkFormattedBodyDirectExpressions(arena.SymbolValue(node.FormattedSource()), syntax, func(source string, _ model.FormattedExpressionRole) {
					if boundary {
						return
					}
					operand := flowir.NewOperandIRIn(scratch, source)
					boundary = !operand.Parsed || printExpressionHasBoundary(operand.Arena, operand.Expression, syntax, depth+1)
				})
				flowir.ReleaseExpressionScratch(scratch)
				if boundary {
					return true
				}
			}
		}
	}
	return false
}

func (c abstractCheckContext) printOperandInvalidArray(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	return c.evaluatedOperandInvalidArray(at, node, operand, operand, state)
}

func (c abstractCheckContext) evaluatedOperandInvalidArray(at int, node flowcfg.Node, evaluation, operand flowir.OperandIR, state flowstate.Reader) bool {
	array, ok := operand.Node()
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if !ok {
		return false
	}
	candidate, ok := c.arrayReadFailureCandidate(operand.Arena, array, state, statement)
	if !ok {
		return false
	}
	indexOperand := operand.Subexpression(candidate.index)
	value, ok := c.verifiedRuntimeOperand(at, statement, indexOperand, state)
	if !ok || !value.Known() || value.Max >= 0 && value.Min < candidate.limit {
		return false
	}
	witness := pkclaims.ArrayIndexWitness{Array: candidate.name, Dimension: candidate.axis, Index: c.printOperandCertificate(node, indexOperand, state)}
	for _, index := range operand.Arena.ArgSpan(array.Left, array.Count) {
		selector := operand.Subexpression(index)
		if _, ok := c.verifiedRuntimeOperand(at, statement, selector, state); !ok {
			return false
		}
	}
	certificate := c.printOperandCertificate(node, evaluation, state)
	if candidate.literal && evaluation.Expression == operand.Expression && evaluation.Arena == operand.Arena {
		return pkclaims.CertifiesDirectArrayIndexWithDeclaration(certificate, witness, candidate.declaration, candidate.axis, candidate.limit)
	}
	return pkclaims.CertifiesEvaluatedArrayIndexWithDeclaration(certificate, witness, candidate.declaration, false, c.runtimeProof.VariableSizeCatalog, candidate.axis, candidate.limit)
}

type arrayReadCandidate struct {
	name        string
	declaration proofsource.ArrayDeclarationWitness
	index       model.ExprID
	axis        int
	limit       int
	literal     bool
}

func (c abstractCheckContext) arrayReadFailureCandidate(arena *flowir.Arena, array model.ExprNode, state flowstate.Reader, statement model.StatementID) (arrayReadCandidate, bool) {
	if c.runtimeProof == nil || array.Kind != model.ExprArray || array.Count == 0 {
		return arrayReadCandidate{}, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, arena.SymbolValue(array.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || declaration.CharacterData || declaration.Dimension != int(array.Count) {
		return arrayReadCandidate{}, false
	}
	dimensions := declaration.Dimensions
	if len(dimensions) == 0 && declaration.Dimension == 1 {
		dimensions = []int{declaration.Size}
	}
	if len(dimensions) != declaration.Dimension {
		return arrayReadCandidate{}, false
	}
	var candidate arrayReadCandidate
	found := false
	for axis, index := range arena.ArgSpan(array.Left, array.Count) {
		part := arena.NodeAt(index)
		if part.Kind != model.ExprInteger && part.Kind != model.ExprName &&
			(floweval.ExpressionHasStateMutation(arena, index) || floweval.ExpressionHasUnsafeCall(arena, index, state)) {
			return arrayReadCandidate{}, false
		}
		value := floweval.EvalAbstractRuntimeReaderID(arena, index, state, c.runtimeProof, statement)
		if !value.Known() || dimensions[axis] <= 0 {
			return arrayReadCandidate{}, false
		}
		if !found && (value.Max < 0 || value.Min >= dimensions[axis]) {
			candidate = arrayReadCandidate{name: name, declaration: declaration, index: index, axis: axis, limit: dimensions[axis], literal: part.Kind == model.ExprInteger}
			found = true
		}
	}
	return candidate, found
}

func (c abstractCheckContext) printOperandCertificate(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) pkexpr.ExprCertificate {
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, operand.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	return flowcertificate.KernelProofCertificate(certificate)
}

func (c abstractCheckContext) printOperandsConstruct(at int, node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	return c.printOperandsConstructWithLegacy(at, node, operands, state, true)
}

func (c abstractCheckContext) printOperandsConstructWithLegacy(at int, node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader, checkLegacy bool) bool {
	if !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) {
		return true
	}
	engine := floweval.ResourceContractEngine(state)
	if _, ok := state.(*sequentialDiagnosticState); !ok {
		state = cloneSequentialDiagnosticState(state)
	}
	for _, operand := range operands {
		if !operand.Parsed {
			return false
		}
		if strings.Contains(operand.Source(), `@"`) && !c.formattedOperandConstructs(node, operand, state) {
			return false
		}
		if checkLegacy && (engine == "emuera-1824" || engine == "common") && strings.Contains(strings.ToUpper(operand.Source()), "GETBIT") && floweval.LoadTimeLegacyGetbitParseFailure(operand.Arena, operand.Expression, state) {
			return false
		}
		if !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) &&
			!c.printNamedSetterCompletes(node, operand, state) && !c.formattedPrintOperandCompletes(at, node, operand, state) {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) printOperandCompletes(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) {
		return true
	}
	if !operand.Parsed {
		return false
	}
	if c.formattedPrintOperandCompletes(at, node, operand, state) {
		return true
	}
	if outcome, known := c.characterAggregateRange(at, node, operand, state); known {
		return outcome.argument == 0
	}
	if c.completedAggregateArithmetic(at, node, operand, state) {
		return true
	}
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	if !c.FactLineage().VerifyExpression(at, ref) {
		return c.printNamedSetterCompletes(node, operand, state)
	}
	certificate := c.printOperandCertificate(node, operand, state)
	if pkexpr.CertifiesExpressionConstruction(certificate) && pkexpr.CertificatePrefixCompletes(certificate, certificate.Root) {
		return true
	}
	return c.printNamedSetterCompletes(node, operand, state)
}

func (c abstractCheckContext) completedAggregateArithmetic(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	root, ok := operand.Node()
	if !ok || root.Kind != model.ExprBinary || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) ||
		!pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
		return false
	}
	var complete func(flowir.OperandIR) (bool, bool)
	complete = func(part flowir.OperandIR) (bool, bool) {
		if outcome, known := c.characterAggregateRange(at, node, part, state); known {
			return true, outcome.argument == 0
		}
		current, ok := part.Node()
		if !ok {
			return false, false
		}
		if current.Kind == model.ExprBinary {
			switch part.Arena.SymbolValue(current.Symbol()) {
			case "+", "-", "*", "&", "|", "^":
				left, leftOK := complete(part.Subexpression(current.Left))
				right, rightOK := complete(part.Subexpression(current.Right))
				return left || right, leftOK && rightOK
			}
		}
		return false, c.numericOperandCompletes(at, node, part, state)
	}
	matched, valid := complete(operand)
	return matched && valid
}

func (c abstractCheckContext) printNamedSetterCompletes(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if c.runtimeProof == nil {
		return false
	}
	outer, ok := operand.Node()
	if !ok || outer.Kind != model.ExprCall || outer.Count != 1 || operand.Arena.SymbolValue(outer.Symbol()) != "ABS" ||
		flowcertificate.AbstractBuiltinShadowed(state, "ABS") || !floweval.BuiltinAvailableInState("ABS", state) {
		return false
	}
	childID := operand.Arena.ArgumentAt(int(outer.Left))
	child := operand.Arena.NodeAt(childID)
	if child.Kind != model.ExprCall || child.Count != 2 || operand.Arena.SymbolValue(child.Symbol()) != "VARSETEX" ||
		flowcertificate.AbstractBuiltinShadowed(state, "VARSETEX") || !floweval.BuiltinAvailableInState("VARSETEX", state) {
		return false
	}
	args := operand.Arena.ArgSpan(child.Left, child.Count)
	name := operand.Arena.NodeAt(args[0])
	value := operand.Arena.NodeAt(args[1])
	if name.Kind != model.ExprString || name.FormattedDynamic() || value.Kind != model.ExprInteger {
		return false
	}
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, operand.Arena.SymbolValue(name.Symbol()))
	if !ok || declaration.String || declaration.Dimension != 1 {
		return false
	}
	certificate := c.printOperandCertificate(node, operand.Subexpression(childID), state)
	return pkclaims.CertifiesNamedSetterTarget(certificate)
}
