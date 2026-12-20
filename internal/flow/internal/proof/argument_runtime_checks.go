package proof

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func (c abstractCheckContext) CheckGuardedMethodChecks(at int, node flowcfg.Node, state flowstate.Reader) {
	c.checkGuardedMethodChecks(at, node, state, false, nil)
}

func (c abstractCheckContext) checkGuardedMethodChecks(at int, node flowcfg.Node, state flowstate.Reader, selectedFormatted bool, numericReady *bool) {
	ir := flowcfg.CfgNodeIR(node)
	if state == nil || ir.UncertainOperands() ||
		at < len(c.skipDisplay) && c.skipDisplay[at] == flowcfg.SkipDisplayOn && flowcfg.SkipDisplayOutputNode(c.nodes, at) {
		return
	}
	cache := runtimeCheckExecutionCache{captureState: true}
	statement := model.StatementID(ir.Index())
	var entryValues map[string]verifiedOperand
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := &c.result.RuntimeChecks[index]
		if check.ArgumentGuard == model.ArgumentGuardNone || !check.Suppressed || check.OnConstruction || check.DeferredFormatted {
			continue
		}
		if check.Site == 0 && (check.ArgumentGuard == model.ArgumentGuardArrayCopyName || check.ArgumentGuard == model.ArgumentGuardArrayCommand && check.ArrayCommandDynamic) {
			if failure, ok := evidenceAt[arrayCommandFailure](c.outcomes, at); ok && failure.guard == check.ArgumentGuard && check.GuardBuiltin == node.Command() {
				if c.commandRuntimeAdmission(node, state) {
					check.Candidate.Message = failure.message
					check.Suppressed = false
				}
				continue
			}
		}
		var execution runtimeCheckSiteExecution
		traced := false
		if !selectedFormatted {
			execution, traced = cache.Lookup(node, check.Site, state, c.runtimeProof)
		}
		if traced && execution.execution[execution.target].skipped {
			continue
		}
		callState := state
		if traced && execution.execution[execution.target].stateBefore != nil {
			callState = execution.execution[execution.target].stateBefore
		} else if !selectedFormatted && !commandGuardOperands(check.ArgumentGuard) &&
			!(check.ArgumentGuard == model.ArgumentGuardXMLMutation && check.Site == 0 && flowir.Key(check.GuardBuiltin) == "XML_ADDATTRIBUTE") && floweval.StatementHasStateMutation(ir) {
			continue
		}
		name, args, ok := graphicsRuntimeCall(node, check.Site)
		if commandGuardOperands(check.ArgumentGuard) {
			args = ir.CachedOperands().Slice()
		}
		if !ok || !strings.EqualFold(check.GuardBuiltin, name) {
			continue
		}
		if check.Site == 0 && (xmlGuardOperands(check.ArgumentGuard) || check.ArgumentGuard == model.ArgumentGuardDataTableType) {
			args = cfgNodeAllOperands(node)
		}
		if strings.HasPrefix(flowir.Key(name), "XML_") && c.xmlMutationTypeRejected(name, args, callState) {
			continue
		}
		if (flowir.Key(name) == "XML_GET" || flowir.Key(name) == "XML_GET_BYNAME") && c.xmlGetOutputRejected(args, callState) {
			continue
		}
		guard := argumentGuard{
			ctx: &c, at: at, node: node, statement: statement, state: state, entryValues: entryValues,
			check: check, name: name, args: args, callState: callState,
			traced: traced, changed: traced && !execution.execution[execution.target].entryUnchanged,
		}
		check.Suppressed = guard.suppressed(selectedFormatted, numericReady)
		entryValues = guard.entryValues
	}
	c.suppressDataTableColumnTailChecks(node, statement)
}

type verifiedOperand struct {
	value flowvalue.Value
	valid bool
}

type argumentGuard struct {
	ctx              *abstractCheckContext
	at               int
	node             flowcfg.Node
	statement        model.StatementID
	check            *model.RuntimeDiagnostic
	name             string
	args             []flowir.OperandIR
	state, callState flowstate.Reader
	traced, changed  bool
	entryValues      map[string]verifiedOperand
	prefixState      flowstate.Reader
	prefixChecked    bool
}

func (g *argumentGuard) suppressed(selectedFormatted bool, numericReady *bool) bool {
	check, args := g.check, g.args
	if commandGuardOperands(check.ArgumentGuard) {
		return g.commandSuppressed()
	}
	if xmlGuardOperands(check.ArgumentGuard) {
		return g.xmlSuppressed()
	}
	switch check.ArgumentGuard {
	case model.ArgumentGuardNumericValue:
		count := check.GuardOperands.Count
		var buffer [3]flowvalue.Value
		if count <= 0 || count > len(buffer) || count > len(args) || check.GuardOperands.Index < 0 || check.GuardOperands.Index >= count {
			return true
		}
		values := buffer[:count]
		for i := range values {
			if floweval.ExpressionHasStateMutation(args[i].Arena, args[i].Expression) && (!selectedFormatted || i != len(args)-1) {
				return true
			}
			value, known := g.value(i)
			if !known || !value.Known() {
				return true
			}
			values[i] = value
		}
		if numericReady != nil {
			*numericReady = true
		}
		return !numericArgumentInvalid(flowir.Key(check.GuardBuiltin), check.GuardOperands.Index, values)
	case model.ArgumentGuardDataTableType:
		return g.dataTableTypeSuppressed()
	case model.ArgumentGuardRGB, model.ArgumentGuardRGBValue:
		count := check.GuardOperands.Count
		if check.ArgumentGuard == model.ArgumentGuardRGBValue {
			count = check.GuardOperands.Index
		}
		for i := range count {
			value, known := g.rgbValue(i)
			if !known || !value.Known() || value.Min < 0 || value.Max > 255 {
				return true
			}
		}
		if check.ArgumentGuard == model.ArgumentGuardRGB {
			return false
		}
		value, known := g.rgbValue(count)
		return !known || !value.Known() || value.Max >= 0 && value.Min <= 255
	case model.ArgumentGuardNumeric:
		value, known := g.value(0)
		return !known || !value.Known()
	case model.ArgumentGuardOperands, model.ArgumentGuardBarLength:
		ready := len(args) >= check.GuardOperands.Count
		for i := 0; ready && i < check.GuardOperands.Count; i++ {
			_, ready = g.value(i)
		}
		if ready && check.ArgumentGuard == model.ArgumentGuardBarLength {
			maximum, ok := g.value(1)
			ready = ok && maximum.Known() && maximum.Min > 0
		}
		return !ready
	case model.ArgumentGuardMask:
		ready := true
		for i := range args {
			if check.GuardOperands.Mask&(uint64(1)<<i) != 0 {
				_, ready = g.value(i)
				if !ready {
					break
				}
			}
		}
		return !ready
	case model.ArgumentGuardArrayRange:
		if check.ArrayLimit < 0 {
			return true
		}
		start, startKnown := g.arrayInteger(2, 0)
		end, endKnown := g.arrayInteger(3, check.ArrayLimit)
		_, exactKnown := g.arrayInteger(4, 0)
		return !startKnown || !endKnown || !exactKnown ||
			start < 0 || start > check.ArrayLimit || end < 0 || end > check.ArrayLimit || !g.arraySelectorReady()
	case model.ArgumentGuardArraySelector:
		ready := g.arraySelectorReady()
		start := check.GuardOperands.Count
		if start == 0 {
			start = 2
		}
		for i := start; ready && i < len(args); i++ {
			_, ready = g.arrayInteger(i, 0)
		}
		return !ready
	case model.ArgumentGuardArrayDynamicRange:
		start, startKnown := g.arrayInteger(2, 0)
		end, endKnown := g.arrayInteger(3, check.ArrayLimit)
		_, exactKnown := g.arrayInteger(4, 0)
		ready := startKnown && endKnown && exactKnown && g.arraySelectorReady()
		if check.GuardOperands.Index == 2 {
			ready = ready && (start < 0 || start > check.ArrayLimit)
		} else {
			ready = ready && start >= 0 && start <= check.ArrayLimit && (end < 0 || end > check.ArrayLimit)
		}
		return !ready
	case model.ArgumentGuardArrayExtrema:
		end, known := g.arrayInteger(check.GuardOperands.Index, check.ArrayLimit)
		return !known || end < 0 || end > check.ArrayLimit || !g.arraySelectorReady()
	case model.ArgumentGuardArrayStart:
		_, known := g.arrayInteger(check.GuardOperands.Index, 0)
		return !known || !g.arraySelectorReady()
	}
	return true
}

func (g *argumentGuard) verifiedPrefix() flowstate.Reader {
	node, name := g.node, g.name

	if g.prefixChecked {
		return g.prefixState
	}
	g.prefixChecked = true
	if !g.changed {
		return nil
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	if len(operands) != 2 || !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) {
		return nil
	}
	first := operands[0]
	expression, ok := first.Node()
	if !ok || expression.Kind != model.ExprUnary || !floweval.IsIncrementOperator(first.Arena.SymbolValue(expression.Symbol())) {
		return nil
	}
	second, ok := operands[1].Node()
	if !ok || second.Kind != model.ExprCall || !strings.EqualFold(operands[1].Arena.SymbolValue(second.Symbol()), name) {
		return nil
	}

	value, _, ok := g.ctx.verifiedFormattedIncrement(g.at, g.statement, first, g.state)
	if !ok {
		return nil
	}
	sequential := cloneSequentialDiagnosticState(g.state)
	var memo *floweval.AbstractEvaluationMemo
	actual := applySequentialDiagnosticExpression(first.Arena, first.Expression, sequential, &memo, g.ctx.runtimeProof, g.statement)
	if flowvalue.SameProofValue(value, actual) {
		g.prefixState = sequential
	}
	return g.prefixState
}

func (g *argumentGuard) value(index int) (flowvalue.Value, bool) {
	if index >= len(g.args) || strings.TrimSpace(g.args[index].Source()) == "" {
		return flowvalue.Unknown(), false
	}
	arg := g.args[index]
	ref := arg
	if expression, ok := arg.Node(); ok && expression.Kind == model.ExprUnary && floweval.IsIncrementOperator(arg.Arena.SymbolValue(expression.Symbol())) {
		ref = arg.Subexpression(expression.Left)
	}
	var before flowvalue.Value
	var original bool
	if term, ok := ref.Node(); ok && term.Kind == model.ExprName && g.traced && !g.changed {
		name := ref.Source()
		entry, cached := g.entryValues[name]
		if !cached {
			entry.value, entry.valid = g.ctx.verifiedRuntimeOperand(g.at, g.statement, ref, g.state)
			if g.entryValues == nil {
				g.entryValues = make(map[string]verifiedOperand)
			}
			g.entryValues[name] = entry
		}
		before, original = entry.value, entry.valid
	} else {
		before, original = g.ctx.verifiedRuntimeOperand(g.at, g.statement, ref, g.state)
	}
	current, preserved := before, original
	if g.changed {
		current, preserved = g.ctx.verifiedRuntimeOperand(g.at, g.statement, ref, g.callState)
	}
	if !original || !preserved {
		return flowvalue.Unknown(), false
	}
	if !flowvalue.SameProofValue(before, current) {
		prefix := g.verifiedPrefix()
		if prefix == nil {
			return flowvalue.Unknown(), false
		}
		value, ok := g.ctx.verifiedRuntimeOperand(g.at, g.statement, ref, prefix)
		if !ok || !flowvalue.SameProofValue(value, current) {
			return flowvalue.Unknown(), false
		}
	}
	if ref.Expression == arg.Expression {
		return current, true
	}
	expression := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(expression, g.callState, arg.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: g.ctx.runtimeProof, Owner: g.ctx.functionName, Statement: g.statement}, g.ctx.functionName)
	value, valid, _ := verifyProofCertificateWithFailure(certificate)
	if !valid || !pkexpr.CertificatePrefixCompletes(flowcertificate.KernelProofCertificate(certificate), certificate.Root) {
		return flowvalue.Unknown(), false
	}
	return value, true
}

func (g *argumentGuard) arrayInteger(index, fallback int) (int, bool) {
	if index >= len(g.args) || strings.TrimSpace(g.args[index].Source()) == "" {
		return fallback, true
	}
	value, ok := g.value(index)
	return value.Min, ok && value.IsConstant()
}

func (g *argumentGuard) rgbValue(index int) (flowvalue.Value, bool) {
	if index >= len(g.args) {
		return flowvalue.Unknown(), false
	}
	mutates := false
	for i := range index {
		mutates = mutates || floweval.ExpressionHasStateMutation(g.args[i].Arena, g.args[i].Expression)
	}
	if !mutates {
		return g.value(index)
	}
	if !g.traced || g.changed {
		return flowvalue.Unknown(), false
	}
	sequential := cloneSequentialDiagnosticState(g.callState)

	for i := range index {
		arg := g.args[i]
		if !floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
			if _, ok := g.ctx.verifiedRuntimeOperand(g.at, g.statement, arg, sequential); !ok {
				return flowvalue.Unknown(), false
			}
			continue
		}
		value, _, ok := g.ctx.verifiedFormattedIncrement(g.at, g.statement, arg, sequential)
		if !ok || !value.Known() || value.Min < 0 || value.Max > 255 {
			return flowvalue.Unknown(), false
		}
		var memo *floweval.AbstractEvaluationMemo
		actual := applySequentialDiagnosticExpression(arg.Arena, arg.Expression, sequential, &memo, g.ctx.runtimeProof, g.statement)
		if !flowvalue.SameProofValue(value, actual) {
			return flowvalue.Unknown(), false
		}
	}
	arg := g.args[index]
	if floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
		value, _, ok := g.ctx.verifiedFormattedIncrement(g.at, g.statement, arg, sequential)
		return value, ok
	}
	return g.ctx.verifiedRuntimeOperand(g.at, g.statement, arg, sequential)
}

func (g *argumentGuard) arraySelectorReady() bool {
	if len(g.args) == 0 {
		return false
	}
	for _, arg := range g.args[1:] {
		if arg.Parsed && (floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) || floweval.ExpressionHasUnsafeCall(arg.Arena, arg.Expression, g.callState)) {
			return false
		}
	}
	node, ok := g.args[0].Node()
	if !ok {
		return false
	}
	if node.Kind == model.ExprName {
		return true
	}
	if node.Kind != model.ExprArray || g.check.ArrayLimit < 0 {
		return false
	}
	selectors := g.args[0].Arena.ArgSpan(node.Left, node.Count)
	var dimensions []int
	if len(selectors) > 1 {
		if g.ctx.runtimeProof == nil {
			return false
		}
		declaration, ok := g.ctx.runtimeProof.SummaryArrayDeclaration(g.ctx.functionName, g.args[0].Arena.SymbolValue(node.Symbol()))
		if !ok || len(declaration.Dimensions) != len(selectors) {
			return false
		}
		dimensions = declaration.Dimensions
	}
	for axis, id := range selectors {
		bound := g.check.ArrayLimit
		if len(dimensions) != 0 {
			bound = dimensions[axis]
		}
		selector := g.args[0].Subexpression(id)
		if term, ok := selector.Node(); ok && term.Kind == model.ExprUnary && floweval.IsIncrementOperator(selector.Arena.SymbolValue(term.Symbol())) {
			if !g.traced || g.changed {
				return false
			}
			value, _, valid := g.ctx.verifiedFormattedIncrement(g.at, g.statement, selector, g.callState)
			if !valid || !value.Known() || value.Min < 0 || value.Max >= bound {
				return false
			}
			continue
		}
		before, original := g.ctx.verifiedRuntimeOperand(g.at, g.statement, selector, g.state)
		value, known := before, original
		if g.changed {
			value, known = g.ctx.verifiedRuntimeOperand(g.at, g.statement, selector, g.callState)
		}
		if !original || !known || !flowvalue.SameProofValue(before, value) || !value.Known() ||
			value.Min < 0 || value.Max >= bound {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) verifiedRuntimeOperand(at int, statement model.StatementID, arg flowir.OperandIR, state flowstate.Reader) (flowvalue.Value, bool) {
	if !arg.Parsed || floweval.ExpressionHasUnsafeCall(arg.Arena, arg.Expression, state) ||
		floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
		return flowvalue.Unknown(), false
	}
	ref := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
	if !c.FactLineage().VerifyExpression(at, ref) {
		return flowvalue.Unknown(), false
	}
	value := floweval.EvalAbstractRuntimeReaderID(arg.Arena, arg.Expression, state, c.runtimeProof, statement)
	return c.verifyRuntimeOperandValue(statement, arg, state, value)
}

func (c abstractCheckContext) verifyRuntimeOperandValue(statement model.StatementID, arg flowir.OperandIR, state flowstate.Reader, value flowvalue.Value) (flowvalue.Value, bool) {
	ref := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, arg.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	verified, ok, _ := verifyProofCertificateWithFailure(certificate)
	if !ok || !flowvalue.SameProofValue(value, verified) || !pkexpr.CertificatePrefixCompletes(flowcertificate.KernelProofCertificate(certificate), certificate.Root) {
		return flowvalue.Unknown(), false
	}
	return value, true
}

func (c abstractCheckContext) verifiedSequentialOperand(at int, statement model.StatementID, arg flowir.OperandIR, state *sequentialDiagnosticState) (flowvalue.Value, bool) {
	if !floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
		return c.verifiedRuntimeOperand(at, statement, arg, state)
	}
	value, next, verified := c.verifiedFormattedIncrement(at, statement, arg, state)
	if !verified {
		return flowvalue.Unknown(), false
	}
	var memo *floweval.AbstractEvaluationMemo
	actual := applySequentialDiagnosticExpression(arg.Arena, arg.Expression, state, &memo, c.runtimeProof, statement)
	expression, _ := arg.Node()
	variable := arg.Arena.NodeAt(expression.Left)
	target := flowcertificate.ScopedVariableName(state, c.namePolicy, arg.Arena.SymbolValue(variable.Symbol()))
	after, known := flowstate.LookupAbstractWriteFact(state, target)
	return value, known && flowvalue.SameProofValue(value, actual) && flowvalue.SameProofValue(next, after)
}

func commandGuardOperands(guard model.ArgumentGuard) bool {
	switch guard {
	case model.ArgumentGuardArrayCommand, model.ArgumentGuardBitCommand, model.ArgumentGuardArrayCopyName:
		return true
	}
	return false
}

func xmlGuardOperands(guard model.ArgumentGuard) bool {
	switch guard {
	case model.ArgumentGuardXMLGetSelector, model.ArgumentGuardXMLGetXPath, model.ArgumentGuardXMLInlineDocument, model.ArgumentGuardXMLDocumentPayload, model.ArgumentGuardXMLMutation, model.ArgumentGuardXMLInsertion, model.ArgumentGuardXMLSetNode:
		return true
	}
	return false
}
