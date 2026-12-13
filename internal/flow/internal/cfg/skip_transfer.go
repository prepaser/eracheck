package cfg

import (
	"strings"
	"unicode"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func outputMayChangeSkipDuringConstruction(node Node, context SkipDisplayContext) bool {
	text := CfgNodeIR(node).Statement().Text
	return callsMayChangeSkipDuringConstruction(node, context, constructionCalls(node, text))
}

func callsMayChangeSkipDuringConstruction(node Node, context SkipDisplayContext, calls []string) bool {
	unique, changesEngine := false, false
	policy := CfgNodeIR(node).NamePolicy()
	for _, raw := range calls {
		name, ok := policy.Normalize(pkpolicy.NameFunctions, raw)
		if !ok {
			return true
		}
		spec, known := contracts.BuiltinView(name)
		if known && policy.Equal(pkpolicy.NameFunctions, name, spec.Name) && floweval.UniqueRestructureMethod(spec.Name) {
			unique = true
		}
		if summary, found := context.Effects[name]; found && (known || CfgNodeIR(node).DefiniteExpressionMethod(name)) {
			if flowcall.SummaryUnknown(summary) || !flowcertificate.RuntimeFactCertifiedSummary(summary) ||
				!summary.PreservationToken.ValidForRevision(summary.SourceRevision) || summary.Effects&contracts.EffectEngine != 0 ||
				summary.UnknownEffects&contracts.EffectEngine != 0 || summary.UnknownWrites&flowcall.UnknownWriteEngine != 0 || summary.TargetWrite {
				changesEngine = true
			}
			continue
		}
		if !known || !policy.Equal(pkpolicy.NameFunctions, name, spec.Name) {
			unique, changesEngine = true, true
			continue
		}
		if spec.MethodSupport != contracts.BuiltinModeled || spec.Writes&contracts.EffectEngine != 0 || spec.Effect == contracts.BuiltinEngineWrite {
			changesEngine = true
		}
	}
	return unique && changesEngine
}

func InputConstructionMayChangeSkip(node Node, context SkipDisplayContext) bool {
	plan := execution.Input(node.Command())
	if !plan.Valid() {
		return false
	}
	if CfgNodeIR(node).UncertainOperands() {
		return true
	}
	switch {
	case !plan.Timed() && !plan.StringInput():
		if node.Scratch != nil && node.Scratch.Engine == "emuera-em" {
			return false
		}
	case !plan.Timed() && plan.StringInput():
		operands := flowir.SplitArguments(node.Operands())
		if len(operands) == 0 {
			return false
		}
		text := operands[0]
		if node.Scratch == nil || node.Scratch.Engine != "emuera-em" {
			text = node.Operands()
		}
		if strings.Contains(text, `\@`) {
			return true
		}
		fragments := floweval.FormattedExpressionEffectSources(text)
		if len(fragments) == 0 && strings.ContainsAny(text, "{}%") {
			return true
		}
		var calls []string
		for _, fragment := range fragments {
			if strings.Contains(fragment, `@"`) || strings.Contains(fragment, `\@`) {
				return true
			}
			statement := flowir.SyntaxStatement{Kind: model.StatementCommand, Command: "IF", Text: "IF " + fragment, Operands: fragment}
			for _, call := range flowir.StatementExprCalls(statement) {
				calls = append(calls, call.Target)
			}
		}
		return callsMayChangeSkipDuringConstruction(node, context, calls)
	case plan.Timed():
	default:
		return false
	}
	return outputMayChangeSkipDuringConstruction(node, context)
}

func InputGuardAfterConstruction(node Node, skip, user SkipDisplayState, context SkipDisplayContext, authority *flowcertificate.SourceAuthorities, loadTime bool) (SkipDisplayState, SkipDisplayState, bool) {
	if loadTime || !InputConstructionMayChangeSkip(node, context) {
		return skip, user, false
	}
	if next, unchanged, ok := knownInputConstructionSkip(node, authority); ok {
		if unchanged {
			return skip, user, false
		}
		uncertain := false
		if skip != next {
			skip, uncertain = skipDisplayUnknown, true
		}
		if user != next {
			user, uncertain = skipDisplayUnknown, true
		}
		return skip, user, uncertain
	}
	return skipDisplayUnknown, skipDisplayUnknown, true
}

func knownInputConstructionSkip(node Node, authority *flowcertificate.SourceAuthorities) (SkipDisplayState, bool, bool) {
	if node.Scratch == nil || node.Scratch.Engine != "emuera-em" || authority == nil || authority.CfgAuthority == nil {
		return 0, false, false
	}
	plan := execution.Input(node.Command())
	if !plan.Valid() || plan.Timed() || !plan.StringInput() {
		return 0, false, false
	}
	ir := CfgNodeIR(node)
	if ir.UncertainOperands() || ir.MetadataBuiltinShadowed("GETNUM") {
		return 0, false, false
	}
	operands := flowir.SplitArguments(node.Operands())
	if len(operands) == 0 {
		return 0, false, false
	}
	text := strings.TrimSpace(operands[0])
	if len(text) < 2 || text[0] != '{' || text[len(text)-1] != '}' {
		return 0, false, false
	}
	ref := flowir.NewOperandIRIn(nil, text[1:len(text)-1])
	if !ref.Parsed {
		return 0, false, false
	}
	arena := ref.Arena
	call := arena.NodeAt(ref.Expression)
	policy := ir.NamePolicy()
	if call.Kind != model.ExprCall || !policy.Equal(pkpolicy.NameFunctions, arena.SymbolValue(call.Symbol()), "GETNUM") || call.Count != 3 {
		return 0, false, false
	}
	args := arena.ArgSpan(call.Left, call.Count)
	first, key, third := arena.NodeAt(args[0]), arena.NodeAt(args[1]), arena.NodeAt(args[2])
	owner := flowir.StatementFunctionOwner(ir)
	if first.Kind != model.ExprName || third.Kind != model.ExprCall || third.Count != 0 {
		return 0, false, false
	}
	if _, _, _, ok := inputArrayDeclaration(owner, arena.SymbolValue(first.Symbol()), policy, authority); !ok {
		return 0, false, false
	}
	function, _, ok := pksummary.CurrentCallee(authority.CfgAuthority, arena.SymbolValue(third.Symbol()))
	if !ok || function.ReturnDirective != "#FUNCTION" || len(function.Parameters) != 0 {
		return 0, false, false
	}
	if key.Kind == model.ExprArray && key.Count == 1 {
		index := arena.NodeAt(arena.ArgumentAt(int(key.Left)))
		size, isString, mutable, ok := inputArrayDeclaration(owner, arena.SymbolValue(key.Symbol()), policy, authority)
		if ok && isString && mutable && index.Kind == model.ExprInteger && index.Integer() >= 0 && index.Integer() < size {
			return 0, true, true
		}
	}
	if key.Kind != model.ExprString || key.FormattedDynamic() {
		return 0, false, false
	}
	return literalMethodSkip(function, authority.Reader)
}

func inputArrayDeclaration(owner, name string, policy pkpolicy.NamePolicy, authority *flowcertificate.SourceAuthorities) (int, bool, bool, bool) {
	name, ok := policy.Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return 0, false, false, false
	}
	if spec, found := pkcontracts.SystemVariable(name); found {
		sizes, found := authority.VariableSizeCatalog.Dimensions(name, policy)
		if !found || !spec.EmueraEM || spec.Rank != 1 || spec.Storage == pkcontracts.VariableCharacter || len(sizes) != 1 || sizes[0] <= 0 ||
			!pkclaims.CertifiesGeneratedArrayIndexDeclaration(name, 0, sizes[0], policy, authority.VariableSizeCatalog) {
			return 0, false, false, false
		}
		return sizes[0], spec.Value == pkcontracts.VariableString, !spec.Constant, true
	}
	declaration, found := authority.SummaryArrayDeclaration(owner, name)
	if !found || declaration.CharacterData || len(declaration.Dimensions) != 1 || declaration.Dimensions[0] <= 0 ||
		!proofsource.CertifiesArrayAggregateDeclaration(declaration, policy) {
		return 0, false, false, false
	}
	parsed := model.ParseDeclaration(declaration.Source)
	if !parsed.Recognized || parsed.Has(model.DeclarationRef) {
		return 0, false, false, false
	}
	shape, found := authority.CertificateVariableShape(owner, name)
	if !found || !shape.ValidFor(owner, name, policy.Revision(), authority.SyntaxPolicy.Revision(), authority.Profile) {
		return 0, false, false, false
	}
	return declaration.Dimensions[0], declaration.String, !shape.IsConstant(), true
}

func literalMethodSkip(function pksummary.SummaryFunction, reader model.IRReader) (SkipDisplayState, bool, bool) {
	seenSkip, seenReturn := false, false
	var skip SkipDisplayState
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return 0, false, false
		}
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, "@") {
			continue
		}
		if text == "#FUNCTION" && !seenSkip && !seenReturn {
			continue
		}
		id := model.StatementID(line.ID)
		record, ok := reader.Statement(id)
		if uint64(id) != line.ID || !ok || record.Kind != model.StatementCommand || reader.Text(record.Text) != line.Source || record.Flags&(model.StatementFlowInvalid|model.StatementSyntaxInvalid|model.StatementUncertainOperands) != 0 {
			return 0, false, false
		}
		switch reader.Symbol(record.Command) {
		case "SKIPDISP":
			if seenSkip || seenReturn {
				return 0, false, false
			}
			value, ok := literalInputGuardInteger(reader, record)
			if !ok {
				return 0, false, false
			}
			skip = skipDisplayOff
			if value != 0 {
				skip = SkipDisplayOn
			}
			seenSkip = true
		case "RETURNF":
			if !seenSkip || seenReturn {
				return 0, false, false
			}
			if _, ok := literalInputGuardInteger(reader, record); !ok {
				return 0, false, false
			}
			seenReturn = true
		default:
			return 0, false, false
		}
	}
	return skip, false, seenSkip && seenReturn
}

func literalInputGuardInteger(reader model.IRReader, statement model.StatementRecord) (int, bool) {
	detail, ok := reader.StatementDetail(statement.Detail)
	if !ok {
		return 0, false
	}
	operand, found := reader.Operand(detail.Expression)
	if !found {
		operands := reader.Operands(detail.Operands)
		if len(operands) != 1 {
			return 0, false
		}
		operand = operands[0]
	}
	text := reader.Text(statement.Text)
	end := uint64(statement.OperandStart) + uint64(statement.OperandLen)
	if end > uint64(len(text)) || strings.TrimSpace(reader.Text(operand.Text)) != strings.TrimSpace(text[statement.OperandStart:end]) || !operand.Parsed() {
		return 0, false
	}
	value, ok := reader.Expr(operand.Expr)
	if !ok || value.Kind != model.ExprInteger {
		return 0, false
	}
	return value.Integer(), true
}

func constructionCalls(node Node, text string) []string {
	calls := append([]string(nil), node.Calls()...)
	if !strings.HasPrefix(node.Command(), "PRINTV") && !strings.Contains(node.Command(), "FORM") && !strings.Contains(text, `@"`) && !strings.Contains(text, `\@`) {
		return calls
	}
	chars := []rune(text)
	for i := 0; i < len(chars); {
		if chars[i] != '_' && !unicode.IsLetter(chars[i]) {
			i++
			continue
		}
		start := i
		i++
		for i < len(chars) && (chars[i] == '_' || unicode.IsLetter(chars[i]) || unicode.IsDigit(chars[i])) {
			i++
		}
		end := i
		for i < len(chars) && unicode.IsSpace(chars[i]) {
			i++
		}
		if i < len(chars) && chars[i] == '(' {
			calls = append(calls, string(chars[start:end]))
		}
	}
	return calls
}

func outputMayMutateDuringConstruction(node Node, effects map[string]flowcall.Summary) bool {
	ir := CfgNodeIR(node)
	text := ir.Statement().Text
	if ir.UncertainOperands() && !(ir.ConditionalPresence() && contracts.ExecutionFor(node.Command()).Operation == contracts.OpPrintPlain) || node.StringMayAlias {
		return true
	}
	unique, mutation := false, floweval.StatementHasStateMutation(ir) || strings.Contains(text, "++") || strings.Contains(text, "--")
	for _, raw := range constructionCalls(node, text) {
		name, ok := ir.NamePolicy().Normalize(pkpolicy.NameFunctions, raw)
		if !ok {
			return true
		}
		spec, known := contracts.BuiltinView(name)
		known = known && ir.NamePolicy().Equal(pkpolicy.NameFunctions, name, spec.Name)
		if known {
			unique = unique || floweval.UniqueRestructureMethod(spec.Name)
		}
		if summary, found := effects[name]; found && (known || ir.DefiniteExpressionMethod(name)) {
			if flowcall.SummaryUnknown(summary) || !flowcertificate.RuntimeFactCertifiedSummary(summary) ||
				!summary.PreservationToken.ValidForRevision(summary.SourceRevision) {
				mutation = true
			} else {
				mutation = mutation || len(summary.Globals) != 0 || len(summary.GlobalElements) != 0 || len(summary.RefParams) != 0 || len(summary.RefWhole) != 0 || len(summary.RefElements) != 0 || summary.Effects != 0 || summary.UnknownEffects != 0 || summary.UnknownWrites != 0 || summary.TargetWrite
			}
			continue
		}
		if !known {
			unique, mutation = true, true
			continue
		}
		mutation = mutation || spec.MethodSupport != contracts.BuiltinModeled || spec.Writes != 0 || spec.Effect == contracts.BuiltinEngineWrite || spec.Effect == contracts.BuiltinResourceWrite
	}
	return unique && mutation
}

type skippedOutputTransfer uint8

const (
	transferOutputNormally skippedOutputTransfer = iota
	preserveSkippedOutput
	joinSkippedOutput
	widenSkippedOutput
)

func outputTransfer(nodes []Node, at int, states []SkipDisplayState, state flowstate.Reader, effects map[string]flowcall.Summary) skippedOutputTransfer {
	if at < 0 || at >= len(nodes) {
		return transferOutputNormally
	}
	if nodes[at].CaseConstructionMayMutate {
		return widenSkippedOutput
	}
	if at >= len(states) || states[at] == skipDisplayOff || !SkipDisplayOutputNode(nodes, at) {
		return transferOutputNormally
	}
	node := nodes[at]
	ir := CfgNodeIR(node)
	if inertMetadataReference(node, state) {
		return transferOutputNormally
	}
	if !ir.UncertainOperands() && !node.StringMayAlias && !node.RawStringAssignment &&
		!floweval.StatementHasStateMutation(ir) && len(constructionCalls(node, ir.Statement().Text)) == 0 &&
		!strings.Contains(ir.Statement().Operands, "++") && !strings.Contains(ir.Statement().Operands, "--") {
		if states[at] == SkipDisplayOn {
			return preserveSkippedOutput
		}
		if node.Command() == "TWAIT" {
			return joinSkippedOutput
		}
		if _, tracked := state.LookupFact(flowstate.NewFactKey("LINECOUNT")); tracked {
			return joinSkippedOutput
		}
		return transferOutputNormally
	}
	if states[at] == SkipDisplayOn && constructionSafePrintIncrement(node, state) {
		return preserveSkippedOutput
	}
	if outputMayMutateDuringConstruction(node, effects) {
		return widenSkippedOutput
	}
	if states[at] == SkipDisplayOn {
		return preserveSkippedOutput
	}
	return joinSkippedOutput
}

func inertMetadataReference(node Node, state flowstate.Reader) bool {
	if node.Command() != "PRINTV" || CfgNodeIR(node).UncertainOperands() {
		return false
	}
	operands := CfgNodeEvaluatedOperands(node, true)
	if len(operands) != 1 || !operands[0].Parsed || operands[0].Arena == nil || !operands[0].Arena.Contains(operands[0].Expression) {
		return false
	}
	arena := operands[0].Arena
	call := arena.NodeAt(operands[0].Expression)
	if call.Kind != model.ExprCall || call.Count < 2 || call.Count > 3 {
		return false
	}
	name := arena.SymbolValue(call.Symbol())
	policy := CfgNodeIR(node).NamePolicy()
	if !policy.Equal(pkpolicy.NameFunctions, name, "GETNUM") || !floweval.BuiltinAvailableInState("GETNUM", state) ||
		flowcertificate.AbstractBuiltinShadowed(state, "GETNUM") || CfgNodeIR(node).MetadataBuiltinShadowed("GETNUM") {
		return false
	}
	args := arena.ArgSpan(call.Left, call.Count)
	if len(args) != int(call.Count) || !arena.Contains(args[0]) {
		return false
	}
	first := arena.NodeAt(args[0])
	if first.Kind != model.ExprName && first.Kind != model.ExprArray {
		return false
	}
	for _, id := range args[1:] {
		if !arena.Contains(id) {
			return false
		}
		argument := arena.NodeAt(id)
		if argument.Kind != model.ExprInteger && (argument.Kind != model.ExprString || argument.FormattedDynamic()) {
			return false
		}
	}
	return true
}

func constructionSafePrintIncrement(node Node, state flowstate.Reader) bool {
	if node.Command() != "PRINTV" || node.StringMayAlias || node.RawStringAssignment || CfgNodeIR(node).UncertainOperands() {
		return false
	}
	operands := CfgNodeEvaluatedOperands(node, true)
	if len(operands) != 1 || !operands[0].Parsed || operands[0].Arena == nil {
		return false
	}
	arena := operands[0].Arena
	id := operands[0].Expression
	if !arena.Contains(id) {
		return false
	}
	expression := arena.NodeAt(id)
	if expression.Kind == model.ExprCall {
		policy := CfgNodeIR(node).NamePolicy()
		if expression.Count != 1 || !policy.Equal(pkpolicy.NameFunctions, arena.SymbolValue(expression.Symbol()), "ABS") ||
			!floweval.BuiltinAvailableInState("ABS", state) || flowcertificate.AbstractBuiltinShadowed(state, "ABS") {
			return false
		}
		args := arena.ArgSpan(expression.Left, expression.Count)
		if len(args) != 1 || !arena.Contains(args[0]) {
			return false
		}
		expression = arena.NodeAt(args[0])
	}
	if expression.Kind != model.ExprUnary || !floweval.IsIncrementOperator(arena.SymbolValue(expression.Symbol())) || !arena.Contains(expression.Left) {
		return false
	}
	return arena.NodeAt(expression.Left).Kind == model.ExprName
}
