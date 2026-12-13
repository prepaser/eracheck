package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func DivisionRiskID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) (bool, bool) {
	return divisionRiskReaderID(arena, id, MapStateAccess(values))
}

func divisionRiskReaderID(
	arena *flowir.Arena,
	id model.ExprID,
	reader flowstate.Reader,
) (bool, bool) {
	return DivisionRiskStateID(arena, id, Context{Reader: reader})
}

func DivisionRiskStateID(
	arena *flowir.Arena,
	id model.ExprID,
	state Context,
) (bool, bool) {
	if arena == nil || !arena.Contains(id) {
		return false, false
	}
	state = prepareAbstractEvaluation(arena, id, state)
	if state.Memo != nil && state.Memo.Arena == arena {
		if result, found := state.Memo.Risk[id]; found {
			return result.definite, result.possible
		}
		if state.Memo.Risk == nil {
			state.Memo.Risk = make(map[model.ExprID]DivisionRiskResult)
		}
		definite, possible := divisionRiskNodeID(arena, id, state)
		state.Memo.Risk[id] = DivisionRiskResult{definite: definite, possible: possible}
		return definite, possible
	}
	return divisionRiskNodeID(arena, id, state)
}

type DivisionRiskResult struct {
	definite bool
	possible bool
}

func divisionRiskNodeID(
	arena *flowir.Arena,
	id model.ExprID,
	state Context,
) (bool, bool) {
	node := arena.NodeAt(id)
	if node.Kind != model.ExprInteger && node.Kind != model.ExprString && node.Kind != model.ExprName && node.Kind != model.ExprCall && state.Access(arena, id).risk {
		if state.RuntimeProof != nil && state.Statement != 0 && strings.Contains(strings.ToUpper(flowir.ExpressionSourceID(arena, id)), "MAP_SET") {
			if sourceProvenZeroDivision(arena, id, state) {
				return true, false
			}
		}
		if node.Kind == model.ExprBinary && (arena.SymbolValue(node.Symbol()) == "/" || arena.SymbolValue(node.Symbol()) == "%") {
			if divisionRiskMutableOperand(arena, node.Right) && ExpressionHasStateMutation(arena, node.Right) {
				value := divisionRiskDivisorValue(arena, node.Right, state)
				if value.IsConstant() && value.Min == 0 {
					return true, false
				}
			}
		}
		return false, false
	}
	switch node.Kind {
	case model.ExprUnary:
		return DivisionRiskStateID(arena, node.Left, state)
	case model.ExprArray:
		return divisionRiskArgs(arena, arena.ArgSpan(node.Left, node.Count), state)
	case model.ExprConditional:
		return divisionRiskConditional(arena, node, state)
	case model.ExprCall:
		return divisionRiskCall(arena, id, node, state)
	case model.ExprBinary:
		return divisionRiskBinary(arena, node, state)
	}
	return false, false
}

func divisionRiskArgs(arena *flowir.Arena, ids []model.ExprID, state Context) (bool, bool) {
	var definite, possible bool
	for _, id := range ids {
		a, b := DivisionRiskStateID(arena, id, state)
		definite, possible = definite || a, possible || b
	}
	return definite, possible
}

func divisionRiskConditional(arena *flowir.Arena, node model.ExprNode, state Context) (bool, bool) {
	definite, possible := DivisionRiskStateID(arena, node.Left, state)
	condition := EvalAbstractStateID(arena, node.Left, state)
	if condition.IsConstant() {
		branch := node.Third
		if condition.Min != 0 {
			branch = node.Right
		}
		a, b := DivisionRiskStateID(arena, branch, state)
		return definite || a, possible || b
	}
	// An unknown condition does not prove that either arm is evaluated. Keep
	// only risks from the condition itself; callers may report only definite
	// failures and must stay silent for path-dependent divisions.
	return definite, possible
}

func divisionRiskCall(arena *flowir.Arena, id model.ExprID, node model.ExprNode, state Context) (bool, bool) {
	args := arena.ArgSpan(node.Left, node.Count)
	name := flowir.FunctionReferenceName(state.Policy(), arena.SymbolValue(node.Symbol()))
	if (name == "XML_ADDATTRIBUTE" || name == "XML_REMOVENODE" || name == "XML_REMOVEATTRIBUTE" || name == "XML_REPLACE") && state.RuntimeProof != nil && state.Statement != 0 && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if (name == "SUMCARRAY" || name == "MAXCARRAY" || name == "MINCARRAY") && len(args) == 3 && arena.Contains(args[1]) && arena.Contains(args[2]) &&
		ExpressionHasStateMutation(arena, args[1]) && state.RuntimeProof != nil && state.Statement != 0 &&
		BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		end := arena.NodeAt(args[2])
		if end.Kind == model.ExprBinary && (arena.SymbolValue(end.Symbol()) == "/" || arena.SymbolValue(end.Symbol()) == "%") && sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if name == "MAP_SET" && len(args) == 3 && state.RuntimeProof != nil && state.Statement != 0 &&
		(ExpressionHasStateMutation(arena, args[1]) || ExpressionHasUnsafeCall(arena, args[1], state.Reader)) &&
		BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if (name == "STRJOIN" || (name == "SAVETEXT" || name == "LOADTEXT") && flowcertificate.KernelProofProfile(state.Reader) == pkvalue.EngineEmueraEM) &&
		state.RuntimeProof != nil && state.Statement != 0 && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		args = RuntimeEvaluatedCallArguments(arena, node, state.Reader)
	}
	orderedPrefix := false
	if spec, ok := flowir.BuiltinSpecForPolicy(state.Policy(), name); ok && (spec.HasEagerPrefix || name == "SAVETEXT" || name == "LOADTEXT" || name == "REGEXPMATCH" || name == "ENUMFILES") && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if GuardedArgumentPlan(name) {
			args = guardedCallArguments(arena, id, name, args, state)
			orderedPrefix = true
		} else {
			count := DivisionRiskEagerArgumentCount(arena, args, name, spec.EagerArguments, state)
			if name == "VARSETEX" && state.RuntimeProof != nil && state.Statement != 0 {
				owner := state.RuntimeProof.Evidence.Owner(state.Statement)
				certificate := BuildSourceProofCertificateWithSummaryDeclarationsOwner(
					flowir.ExprRef{Arena: arena, ID: id}, state.Reader, flowir.ExpressionSourceID(arena, id),
					flowcertificate.SummaryDeclarationSource{Authority: state.RuntimeProof, Owner: owner, Statement: state.Statement}, owner,
				)
				if pkclaims.CertifiesNamedSetterTarget(flowcertificate.KernelProofCertificate(certificate)) {
					count = len(args)
				}
			}
			if divisionRiskXMLCall(name) || name == "XML_SET" || name == "XML_SET_BYNAME" {
				args = DivisionRiskResourceEvaluationOrder(name, args)
				orderedPrefix = true
			}
			args = args[:min(count, len(args))]
		}
	}
	if !orderedPrefix && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		args = DivisionRiskResourceEvaluationOrder(name, args)
	}
	if name == "HTML_STRINGLINES" {
		args = HtmlStringLinesEvaluatedArgs(arena, args, state.Reader)
	}
	var definite, possible, written bool
	for _, argument := range args {
		access := expressionAccessID(arena, argument, state.Reader, written)
		if access.risk {
			break
		}
		a, b := DivisionRiskStateID(arena, argument, state)
		definite, possible = definite || a, possible || b
		written = access.writes
	}
	return definite, possible
}

func sourceProvenZeroDivision(arena *flowir.Arena, id model.ExprID, state Context) bool {
	owner := state.RuntimeProof.Evidence.Owner(state.Statement)
	certificate := BuildSourceProofCertificateWithSummaryDeclarationsOwner(flowir.ExprRef{Arena: arena, ID: id}, state.Reader, flowir.ExpressionSourceID(arena, id),
		flowcertificate.SummaryDeclarationSource{Authority: state.RuntimeProof, Owner: owner, Statement: state.Statement}, owner)
	return pkexpr.HasZeroDivision(flowcertificate.KernelProofCertificate(certificate))
}

func divisionRiskResourceFamily(name string) (contracts.BuiltinResourceFamily, bool) {
	switch flowir.Key(name) {
	case "MAP_SET", "MAP_FROMXML", "MAP_HAS", "MAP_GET", "MAP_REMOVE", "MAP_GETKEYS":
		return contracts.BuiltinResourceMap, true
	case "XML_SET", "XML_SET_BYNAME", "XML_GET", "XML_GET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return contracts.BuiltinResourceXML, true
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL":
		return contracts.BuiltinResourceDataTable, true
	case "GCREATE", "GFILLRECTANGLE", "GCLEAR":
		return contracts.BuiltinResourceGraphics, true
	case "GCREATEFROMFILE", "GLOAD", "GSAVE", "GSETCOLOR", "GSETFONT", "CBGSETG":
		return contracts.BuiltinResourceGraphics, true
	case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME":
		return contracts.BuiltinResourceSprite, true
	default:
		return contracts.BuiltinResourceNone, false
	}
}

func DivisionRiskResourcePresent(arena *flowir.Arena, first model.ExprID, name string, state Context) bool {
	if arena == nil || state.Reader == nil || !arena.Contains(first) {
		return false
	}
	value := EvalAbstractStateID(arena, first, state)
	name = flowir.Key(name)
	if (name == "XML_SET" || name == "XML_ADDNODE" || name == "XML_ADDATTRIBUTE") && value.Kind == flowvalue.StringValue && xmlproof.ValidLiteralXMLDocument(value.Text) {
		return true
	}
	family, ok := divisionRiskResourceFamily(name)
	if !ok {
		return false
	}
	if family == contracts.BuiltinResourceGraphics && (!value.IsConstant() || value.Min < 0 || int64(value.Max) > math.MaxInt32) {
		return false
	}
	resource, ok := ResourceStateKeyValueForProfile(family, value, flowcertificate.KernelProofProfile(state.Reader))
	if !ok {
		return false
	}
	present, found := state.Reader.LookupFact(flowstate.NewFactKey(resource))
	expected := 1
	if name == "GCREATE" || name == "GCREATEFROMFILE" || name == "GLOAD" || name == "SPRITECREATE" || name == "SPRITEANIMECREATE" {
		expected = 0
	}
	if !found || !present.IsConstant() || present.Min != expected {
		return false
	}
	if name == "SPRITEANIMEADDFRAME" {
		anime, known := state.Reader.LookupFact(flowstate.NewFactKey(SpriteAnimeStateKey(resource)))
		return known && anime.IsConstant() && anime.Min == 1
	}
	return true
}

func divisionRiskXMLCall(name string) bool {
	switch flowir.Key(name) {
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		return true
	default:
		return false
	}
}

func divisionRiskXMLCallPrefix(name string, count int, present bool) int {
	prefix := 1
	if (name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME") && count >= 4 ||
		(name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME") && count >= 5 {
		prefix++
	}
	if present {
		prefix++
	}
	return min(prefix, count)
}

func divisionRiskResourceCallEvaluatesAll(arena *flowir.Arena, args []model.ExprID, name string, state Context) bool {
	return divisionRiskResourceArgumentCount(arena, args, name, state) == len(args)
}

func divisionRiskResourceArgumentCount(arena *flowir.Arena, args []model.ExprID, name string, state Context) int {
	if len(args) == 0 || !DivisionRiskResourcePresent(arena, args[0], name, state) {
		return 0
	}
	switch flowir.Key(name) {
	case "MAP_SET", "MAP_FROMXML", "MAP_HAS", "MAP_GET", "MAP_REMOVE", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL",
		"GCREATEFROMFILE", "GLOAD":
		return len(args)
	case "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return min(2, len(args))
	case "XML_ADDNODE":
		if len(args) >= 3 && len(args) <= 5 {
			for _, index := range []int{0, 1, 3, 4} {
				if index < len(args) && (ExpressionHasStateMutation(arena, args[index]) || ExpressionHasUnsafeCall(arena, args[index], state.Reader)) {
					return 0
				}
			}
			document := EvalAbstractStateID(arena, args[0], state)
			path := EvalAbstractStateID(arena, args[1], state)
			if document.Kind == flowvalue.StringValue && path.Kind == flowvalue.StringValue && xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
				return len(args)
			}
		}
		return 0
	case "GCREATE", "GSETCOLOR", "GFILLRECTANGLE", "GCLEAR", "CBGSETG":
		return divisionRiskGraphicsArgumentCount(arena, args, name, state)
	case "GSAVE", "GSETFONT":
		return len(args)
	case "SPRITEANIMECREATE":
		return len(args)
	case "SPRITECREATE":
		if len(args) > 1 && DivisionRiskResourcePresent(arena, args[1], "GSETCOLOR", state) {
			return len(args)
		}
		return 0
	case "SPRITEANIMEADDFRAME":
		return 0
	case "XML_SET", "XML_SET_BYNAME":
		if len(args) < 2 {
			return 0
		}
		path := EvalAbstractStateID(arena, args[1], state)
		if path.Kind == flowvalue.StringValue && xmlproof.XMLXPathCanSelectNodes(path.Text) {
			return len(args)
		}
		return min(2, len(args))
	default:
		return 0
	}
}

func divisionRiskGraphicsArgumentCount(arena *flowir.Arena, args []model.ExprID, name string, state Context) int {
	return GraphicsArgumentPrefix(name, len(args), func(index int) flowvalue.Value {
		if index < 0 || index >= len(args) {
			return flowvalue.Value{}
		}
		return EvalAbstractStateID(arena, args[index], state)
	})
}

func DivisionRiskResourceEvaluationOrder(name string, args []model.ExprID) []model.ExprID {
	order := contracts.MethodArgumentOrder(name, len(args), false)
	if order == nil {
		return args
	}
	evaluated := make([]model.ExprID, len(order))
	for at, index := range order {
		evaluated[at] = args[index]
	}
	return evaluated
}

func DivisionRiskEagerArgumentCount(
	arena *flowir.Arena,
	args []model.ExprID,
	name string,
	count int,
	state Context,
) int {
	if len(args) == 0 {
		return count
	}
	if name == "ALLSAMES" || name == "ENCODETOUNI" {
		operands := make([]flowir.OperandIR, len(args))
		for index, id := range args {
			operands[index] = flowir.OperandIR{Arena: arena, Expression: id, Parsed: true}
		}
		for index := range args {
			if InvocationArgumentEvaluation(name, index, operands, state.Reader) != pkexpr.ArgumentMustEvaluate {
				return index
			}
		}
		return len(args)
	}
	if resourceCount := divisionRiskResourceArgumentCount(arena, args, name, state); resourceCount > 0 {
		return min(resourceCount, len(args))
	}
	if divisionRiskResourceCallEvaluatesAll(arena, args, name, state) {
		return len(args)
	}
	if name == "SPRITEANIMEADDFRAME" && len(args) > 1 && DivisionRiskResourcePresent(arena, args[0], name, state) && DivisionRiskResourcePresent(arena, args[1], "GSETCOLOR", state) {
		return divisionRiskGraphicsArgumentCount(arena, args, name, state)
	}
	if divisionRiskXMLCall(name) {
		return divisionRiskXMLCallPrefix(name, len(args), DivisionRiskResourcePresent(arena, args[0], name, state))
	}
	first := EvalAbstractStateID(arena, args[0], state)
	switch name {
	case "GCLEAR":
		if first.Known() && first.Min >= 0 && int64(first.Max) <= math.MaxInt32 {
			return 2
		}
	case "CBGSETBUTTONSPRITE":
		return divisionRiskGraphicsArgumentCount(arena, args, name, state)
	}
	return count
}

func divisionRiskBinary(arena *flowir.Arena, node model.ExprNode, state Context) (bool, bool) {
	op := arena.SymbolValue(node.Symbol())
	if contracts.BinaryFor(op).DivisorFirst {
		definite, possible := DivisionRiskStateID(arena, node.Right, state)
		divisor := divisionRiskDivisorValue(arena, node.Right, state)
		if divisor.IsConstant() && divisor.Min == 0 {
			return true, possible
		}
		leftDefinite, leftPossible := DivisionRiskStateID(arena, node.Left, state)
		definite, possible = definite || leftDefinite, possible || leftPossible
		if !divisor.Known() {
			return definite, true
		}
		if divisor.Min > 0 || divisor.Max < 0 {
			return definite, possible
		}
		return definite, true
	}
	definite, possible := DivisionRiskStateID(arena, node.Left, state)
	left := EvalAbstractStateID(arena, node.Left, state)
	if divisionRiskShortCircuit(left, op) {
		return definite, possible
	}
	if contracts.BinaryFor(op).Lazy {
		canFalse, canTrue := flowvalue.AbstractTruth(left)
		if canFalse && canTrue {
			return definite, possible
		}
	}
	a, b := DivisionRiskStateID(arena, node.Right, state)
	definite, possible = definite || a, possible || b
	return definite, possible
}

func divisionRiskDivisorValue(arena *flowir.Arena, id model.ExprID, state Context) flowvalue.Value {
	if !divisionRiskMutableOperand(arena, id) || !ExpressionHasStateMutation(arena, id) || state.Reader == nil {
		return EvalAbstractStateID(arena, id, state)
	}
	values := flowvalue.Env{}
	state.Reader.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		values[key.Name] = value
		return true
	})
	view := MapStateView{Values: values, NamePolicy: state.Policy()}
	state.Reader, state.Editor, state.Values, state.MapMode = view, view, values, true
	state.Memo = nil
	return EvalAbstractStateID(arena, id, state)
}

func divisionRiskMutableOperand(arena *flowir.Arena, id model.ExprID) bool {
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return true
	case model.ExprUnary:
		if IsIncrementOperator(arena.SymbolValue(node.Symbol())) && arena.NodeAt(node.Left).Kind != model.ExprName {
			return false
		}
		return divisionRiskMutableOperand(arena, node.Left)
	case model.ExprBinary:
		return divisionRiskMutableOperand(arena, node.Left) && divisionRiskMutableOperand(arena, node.Right)
	default:
		return false
	}
}

func divisionRiskShortCircuit(left flowvalue.Value, op string) bool {
	_, skip := contracts.BinaryFor(op).ShortCircuit(flowvalue.AbstractTruth(left))
	return skip
}

func evalAbstract(x flowir.Expr, values map[string]flowvalue.Value) flowvalue.Value {
	arena, id := flowir.CompactExpression(x)
	if id == 0 {
		return flowvalue.Unknown()
	}
	return EvalAbstractID(arena, id, values)
}

func EvalAbstractID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) flowvalue.Value {
	return EvalAbstractStateID(arena, id, Context{
		Reader: MapTransferAccess(values, arena.ArenaPolicy()), Values: values, MapMode: true,
	})
}

func evalAbstractMutableID(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor) flowvalue.Value {
	return evalAbstractMutableIDWithRuntime(arena, id, editor, nil, 0)
}

func evalAbstractMutableIDWithRuntime(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor, runtime *flowcertificate.SourceAuthorities, statement model.StatementID) flowvalue.Value {
	return evalAbstractMutableIDWithCompletion(arena, id, editor, runtime, statement, nil)
}

func evalAbstractMutableIDWithCompletion(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor, runtime *flowcertificate.SourceAuthorities, statement model.StatementID, completion *pkexpr.Completion) flowvalue.Value {
	if editor == nil {
		return flowvalue.Unknown()
	}
	state := Context{Reader: editor, Editor: editor, RuntimeProof: runtime, Statement: statement, completion: completion}
	if values, ok := editor.(MapStateView); ok {
		state.Values, state.MapMode = values.Values, true
	}
	if values, ok := editor.(MapStateAccess); ok {
		state.Values, state.MapMode = flowvalue.Env(values), true
	}
	return EvalAbstractStateID(arena, id, state)
}

func evalAbstractMutationID(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor) flowvalue.Value {
	if editor == nil {
		return flowvalue.Unknown()
	}
	state := Context{Reader: editor, Editor: editor, mutationOnly: true}
	if values, ok := editor.(MapStateView); ok {
		state.Values, state.MapMode = values.Values, true
	}
	if values, ok := editor.(MapStateAccess); ok {
		state.Values, state.MapMode = flowvalue.Env(values), true
	}
	return EvalAbstractStateID(arena, id, state)
}
