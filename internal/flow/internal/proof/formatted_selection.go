package proof

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (c abstractCheckContext) formattedOperandStringType(operand flowir.OperandIR, state flowstate.Reader, depth int, statement flowcfg.Node) (bool, bool) {
	if depth >= 32 {
		return false, false
	}
	node, ok := operand.Node()
	if !ok {
		return false, false
	}
	if node.Kind == model.ExprCall {
		name := flowir.FunctionReferenceName(c.namePolicy, operand.Arena.SymbolValue(node.Symbol()))
		ir := flowcfg.CfgNodeIR(statement)
		if ir.Model != nil && ir.MetadataBuiltinShadowed(name) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			kind, _, known := c.runtimeProof.CertificateSourceMethodType(name)
			return kind == pkvalue.StringValue, known
		}
	}
	if node.Kind != model.ExprBinary && node.Kind != model.ExprConditional {
		if value, known := c.operandStringType(operand, state); known {
			return value, true
		}
	}
	if node.Kind == model.ExprName && c.runtimeProof != nil {
		name := operand.Arena.SymbolValue(node.Symbol())
		shape, known := c.runtimeProof.CertificateVariableShapeAt(c.functionName, name, flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(statement)))
		if known {
			if shape.IsStringScalar() {
				return true, true
			}
			if shape.IsNumericScalar() {
				return false, true
			}
		}
	}
	switch node.Kind {
	case model.ExprUnary:
		value, known := c.formattedOperandStringType(operand.Subexpression(node.Left), state, depth+1, statement)
		return false, known && !value
	case model.ExprBinary:
		op := operand.Arena.SymbolValue(node.Symbol())
		left, leftKnown := c.formattedOperandStringType(operand.Subexpression(node.Left), state, depth+1, statement)
		right, rightKnown := c.formattedOperandStringType(operand.Subexpression(node.Right), state, depth+1, statement)
		if !leftKnown || !rightKnown {
			return false, false
		}
		switch op {
		case "+":
			return left, left == right
		case "*":
			return left || right, !left || !right
		case "==", "=", "!=", "<>", "<", "<=", ">", ">=":
			return false, left == right
		case "-", "/", "%", "&", "|", "^", "<<", ">>", "&&", "||", "^^", "!&", "!|", "!^":
			return false, !left && !right
		}
	case model.ExprConditional:
		left, leftKnown := c.formattedOperandStringType(operand.Subexpression(node.Right), state, depth+1, statement)
		right, rightKnown := c.formattedOperandStringType(operand.Subexpression(node.Third), state, depth+1, statement)
		return left, leftKnown && rightKnown && left == right
	case model.ExprCall:
		name := flowir.FunctionReferenceName(c.namePolicy, operand.Arena.SymbolValue(node.Symbol()))
		spec, known := flowir.BuiltinSpecForPolicy(c.namePolicy, name)
		if known && spec.Kind&contracts.BuiltinMethod != 0 && floweval.BuiltinAvailableInState(name, state) &&
			!flowcertificate.AbstractBuiltinShadowed(state, name) && spec.Return != contracts.BuiltinVoid {
			return spec.Return == contracts.BuiltinString, true
		}
		summary, found := c.effects[name]
		capability, valid := flowcall.LookupSummaryAuthority(state, name)
		if found && valid && capability.Capability == summary.Capability && capability.Revision == summary.SourceRevision {
			if value, ok := capability.ReturnValue(); ok && (value.Kind == pkvalue.IntegerValue || value.Kind == pkvalue.StringValue) {
				return value.Kind == pkvalue.StringValue, true
			}
		}
		if node.Count == 0 {
			kind, arity, known := c.runtimeProof.CertificateSourceMethodType(name)
			return kind == pkvalue.StringValue, known && arity == 0
		}
	}
	return false, false
}

func (c abstractCheckContext) formattedFieldCompletes(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader, wantString bool) bool {
	if c.runtimeProof == nil || !operand.Parsed || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
		return false
	}
	root, ok := operand.Node()
	if ok && root.Kind == model.ExprName {
		name := operand.Arena.SymbolValue(root.Symbol())
		shape, known := c.runtimeProof.CertificateVariableShapeAt(c.functionName, name, flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)))
		if known && (wantString && shape.IsStringScalar() || !wantString && shape.IsNumericScalar()) {
			return true
		}
	}
	if value, known := c.formattedOperandStringType(operand, state, 0, node); !known || value != wantString {
		return false
	}
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	if !c.FactLineage().VerifyExpression(at, ref) {
		return false
	}
	certificate := c.printOperandCertificate(node, operand, state)
	return pkexpr.CertifiesExpressionConstruction(certificate) && pkexpr.CertificatePrefixCompletes(certificate, certificate.Root)
}

func (c abstractCheckContext) advanceFormattedCall(node flowcfg.Node, operand flowir.OperandIR, state *sequentialDiagnosticState) bool {
	call, ok := operand.Node()
	if !ok || call.Kind != model.ExprCall || call.Count != 0 || c.runtimeProof == nil {
		return false
	}
	name := flowir.FunctionReferenceName(c.namePolicy, operand.Arena.SymbolValue(call.Symbol()))
	summary, found := c.effects[name]
	if !found || summary.ParameterCount != 0 || !flowcall.AbstractWritesCertified(summary) {
		return false
	}
	capability, known := flowcall.LookupSummaryAuthority(state, name)
	if !known || capability.Capability != summary.Capability || capability.Revision != summary.SourceRevision || !capability.Completes(name, nil) {
		return false
	}
	methodResult, arity, known := c.runtimeProof.CertificateSourceMethodType(name)
	if !known || methodResult != pkvalue.IntegerValue || arity != 0 {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return false
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	for _, invocation := range c.invocations[node.Location()] {
		if invocation.Target != name || len(invocation.Args) != 0 || invocation.BuiltinEffect != 0 ||
			invocation.Optional || invocation.Site == 0 || int(invocation.Site) > len(calls) {
			continue
		}
		if _, bound := floweval.SummaryInvocationOccurrenceAt(ir, invocation); !bound ||
			strings.TrimSpace(ir.Model.Reader.Text(calls[invocation.Site-1].Text)) != strings.TrimSpace(operand.Source()) {
			continue
		}
		floweval.ApplyStaticPrivateCallState(ir, state, summary, invocation, true, c.runtimeProof)
		floweval.ApplyFunctionEffectStateForIR(ir, state, summary, invocation,
			flowcertificate.RuntimeFactAuthenticatedCallIR(ir, ir.Statement().Command, invocation), c.runtimeProof)
		floweval.ApplyStaticPrivateCallPost(ir, state, summary, invocation, true, c.runtimeProof)
		return true
	}
	return false
}

type formattedSelection struct {
	source    string
	states    []flowstate.Reader
	revisions []uint64
	valid     []bool
	active    map[string]bool
	blocked   map[string]bool
	hadEffect bool
	complete  bool
	reliable  bool
	final     *sequentialDiagnosticState
}

func (c abstractCheckContext) selectFormattedBody(at int, node flowcfg.Node, state flowstate.Reader, source string, arena *flowir.Arena) formattedSelection {
	return c.selectFormattedBodyDepth(at, node, state, source, arena, 0)
}

func (c abstractCheckContext) selectFormattedBodyDepth(at int, node flowcfg.Node, state flowstate.Reader, source string, arena *flowir.Arena, depth int) formattedSelection {
	if depth >= 32 {
		return formattedSelection{}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	sequential := cloneSequentialDiagnosticState(state)
	selection := formattedSelection{active: make(map[string]bool)}
	block := func(source string) {
		if selection.blocked == nil {
			selection.blocked = make(map[string]bool)
		}
		selection.blocked[strings.TrimSpace(source)] = true
	}
	reliable := true
	var snapshot flowstate.Reader = state
	var snapshotRevision uint64
	type cachedFact struct {
		value flowvalue.Value
		ok    bool
	}
	var cacheRevision uint64
	cache := make(map[string]cachedFact)
	verified := func(operand flowir.OperandIR) (flowvalue.Value, bool) {
		node, ok := operand.Node()
		if !ok || node.Kind != model.ExprName {
			return c.verifiedRuntimeOperand(at, statement, operand, sequential)
		}
		if cacheRevision != sequential.revision {
			clear(cache)
			cacheRevision = sequential.revision
		}
		name := operand.Source()
		if result, ok := cache[name]; ok {
			return result.value, result.ok
		}
		value, valid := c.verifiedRuntimeOperand(at, statement, operand, sequential)
		cache[name] = cachedFact{value, valid}
		return value, valid
	}
	selected, complete := floweval.SelectFormattedBody(source, func(condition string) (bool, bool) {
		selection.active[strings.TrimSpace(condition)] = true
		if !reliable {
			block(condition)
			return false, false
		}
		if value, ok := flowir.EvalConstExpr(condition, nil); ok {
			return value != 0, true
		}
		operand := flowir.NewOperandIRIn(arena, condition)
		value, ok := verified(operand)
		return value.Min != 0, ok && value.IsConstant()
	}, func(field string, numeric bool) {
		if sequential.revision != snapshotRevision {
			snapshot = cloneSequentialDiagnosticState(sequential)
			snapshotRevision = sequential.revision
		}
		selection.states = append(selection.states, snapshot)
		selection.revisions = append(selection.revisions, sequential.revision)
		selection.valid = append(selection.valid, reliable)
		var text string
		knownText := false
		widthFails := func(value flowvalue.Value) bool {
			minimum := formattedMinimumWidth(value)
			if minimum >= 0 {
				return false
			}
			maxDelta := int64(math.MaxInt32)
			if !numeric && knownText {
				// Supported code pages encode each UTF-16 unit in at most two bytes.
				maxDelta = int64(len(text))
				if strings.IndexFunc(text, func(r rune) bool { return r > 127 }) < 0 {
					maxDelta = 0
				}
			}
			return numeric || minimum < math.MinInt32+maxDelta
		}
		for i, part := range flowir.SplitArguments(field) {
			if i >= 2 {
				break
			}
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			selection.active[part] = true
			if !reliable {
				block(part)
				continue
			}
			operand := flowir.NewOperandIRIn(arena, part)
			if !operand.Parsed {
				reliable = false
				continue
			}
			if i == 0 && numeric {
				if current, ok := operand.Node(); ok && current.Kind == model.ExprName && c.formattedFieldCompletes(at, node, operand, sequential, false) {
					continue
				}
			}
			if floweval.ExpressionHasStateMutation(arena, operand.Expression) {
				selection.hadEffect = true
				value, _, ok := c.verifiedFormattedIncrement(at, statement, operand, sequential)
				if !ok {
					reliable = false
					continue
				}
				var memo *floweval.AbstractEvaluationMemo
				actual := applySequentialDiagnosticExpression(arena, operand.Expression, sequential, &memo, c.runtimeProof, statement)
				if !flowvalue.SameProofValue(value, actual) {
					reliable = false
				}
				if i == 1 && widthFails(value) {
					reliable = false
				}
				continue
			}
			if floweval.ExpressionHasUnsafeCall(arena, operand.Expression, sequential) {
				selection.hadEffect = true
				call, parsed := operand.Node()
				ir := flowcfg.CfgNodeIR(node)
				if parsed && call.Kind == model.ExprCall && call.Count == 1 &&
					flowir.FunctionReferenceName(c.namePolicy, arena.SymbolValue(call.Symbol())) == "STRFORM" &&
					floweval.BuiltinAvailableInState("STRFORM", sequential) && !flowcertificate.AbstractBuiltinShadowed(sequential, "STRFORM") && (ir.Model == nil || !ir.MetadataBuiltinShadowed("STRFORM")) &&
					pkexpr.VerifySourceExpression(operand.Source(), c.printOperandCertificate(node, operand, sequential)) {
					argument := operand.Subexpression(arena.ArgumentAt(int(call.Left)))
					value, ok := verified(argument)
					if ok && value.Kind == flowvalue.StringValue && c.generatedFormattedSourceConstructs(node, value.Text, arena, sequential) {
						nested := c.selectFormattedBodyDepth(at, node, sequential, value.Text, arena, depth+1)
						body := model.ParseFormattedBody(nested.source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
						if nested.complete && nested.reliable && nested.final != nil && body.Complete && !body.Invalid && !body.Triple && len(body.Parts) == len(nested.states) {
							sequential = nested.final
							if i == 1 {
								reliable = false
							}
							continue
						}
					}
				}
				if c.advanceFormattedCall(node, operand, sequential) {
					if i == 1 {
						reliable = false
					}
					continue
				}
				reliable = false
				continue
			}
			value, ok := verified(operand)
			if i == 0 && !numeric && ok && value.Kind == flowvalue.StringValue {
				text, knownText = value.Text, true
			}
			if !ok {
				isString, known := c.formattedOperandStringType(operand, sequential, 0, node)
				if !known || !c.formattedFieldCompletes(at, node, operand, sequential, isString) {
					reliable = false
				}
			}
			if i == 1 && widthFails(value) {
				reliable = false
			}
		}
	})
	selection.source, selection.complete = selected, complete
	selection.reliable, selection.final = reliable, sequential
	return selection
}

func formattedMinimumWidth(value flowvalue.Value) int64 {
	if !value.Known() {
		return math.MinInt32
	}
	start := uint64(uint32(value.Min))
	span := uint64(value.Max) - uint64(value.Min)
	boundary := uint64(1 << 31)
	if start >= boundary {
		boundary += 1 << 32
	}
	if span >= boundary-start {
		return math.MinInt32
	}
	return int64(int32(value.Min))
}
