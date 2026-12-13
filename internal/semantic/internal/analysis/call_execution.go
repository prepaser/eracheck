package analysis

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type semanticCallExecution struct {
	name     string
	excluded bool
}

// The semantic traversal appends a statement's expression references together.
func statementExpressions(refs []model.ExpressionReference) func(func([]model.ExpressionReference) bool) {
	return func(yield func([]model.ExpressionReference) bool) {
		for len(refs) > 0 {
			end := 1
			for end < len(refs) && refs[end].Statement == refs[0].Statement && refs[end].At.File == refs[0].At.File {
				end++
			}
			if !yield(refs[:end]) {
				return
			}
			refs = refs[end:]
		}
	}
}

func (a *projectAnalyzer) markBuiltinArgumentExclusions(project model.Project) {
	sources := project.SourceView()
	if len(sources) == 0 {
		return
	}
	reader := sources[0].IR
	for refs := range statementExpressions(a.result.Expressions) {
		for _, parent := range refs {
			invalidShape := a.invalidBuiltinShape(parent)
			if !invalidShape && !a.invalidBuiltinPrefix(parent) {
				continue
			}
			operands := reader.Operands(parent.Operands)
			if !invalidShape {
				if len(operands) < 2 {
					continue
				}
				operands = operands[1:]
			}
			for _, operand := range operands {
				for index := range refs {
					if containedCallSpan(operand.Text, refs[index].CallText) {
						if invalidShape {
							refs[index].BlockedByParent = true
						} else {
							refs[index].Excluded = true
						}
					}
				}
			}
		}
	}
}

func (a *projectAnalyzer) invalidBuiltinShape(ref model.ExpressionReference) bool {
	name := a.names.Function(ref.Target)
	if !a.names.FunctionKnown() {
		return false
	}
	spec, ok := contracts.BuiltinView(name)
	if !ok || spec.Name != name || spec.Kind&contracts.BuiltinMethod == 0 ||
		spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return false
	}
	invalid := false
	if counts := spec.CountContractsForEngine(a.config.Engine); counts != nil {
		_, valid := counts[len(ref.Arguments)]
		invalid = !valid
	} else if contract := spec.MethodContractForEngine(a.config.Engine); contract != nil {
		invalid = len(ref.Arguments) < contract.Min || contract.Max >= 0 && len(ref.Arguments) > contract.Max
	}
	if !invalid || a.customBuiltin(name) || a.userFunctionMayBind(ref.Target) {
		return false
	}
	_, user := a.symbols.Function(name)
	return !user
}

func (a *projectAnalyzer) markConstantExpressionExclusions(project model.Project) {
	if !a.names.VariableKnown() || !a.names.FunctionKnown() {
		return
	}
	policy, known := semanticCallSyntaxPolicy(a.loader.Runtime)
	if !known {
		return
	}
	type referenceKey struct {
		file      string
		statement model.StatementID
	}
	byStatement := make(map[referenceKey][]int)
	for index, ref := range a.result.Expressions {
		if ref.Statement == 0 {
			continue
		}
		key := referenceKey{file: ref.At.File, statement: ref.Statement}
		byStatement[key] = append(byStatement[key], index)
	}
	for _, source := range project.SourceView() {
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok {
				continue
			}
			detail, ok := source.IR.StatementDetail(record.Detail)
			if !ok || detail.Evaluated.Count == 0 {
				continue
			}
			for _, operand := range source.IR.Operands(detail.Evaluated) {
				text := source.IR.Text(operand.Text)
				if !strings.ContainsAny(text, "?&|") {
					continue
				}
				refs := a.expressionReferencesInOperand(byStatement[referenceKey{file: source.Path, statement: line.Statement}], operand.Text)
				if len(refs) == 0 {
					continue
				}
				store := model.NewExprStore()
				id, parsed := model.ParseExecutionExpressionWithPolicy(&store, text, policy)
				if !parsed {
					continue
				}
				var execution []semanticCallExecution
				owner := a.result.Expressions[refs[0]].Owner
				constants, scopeKnown := a.globalConstants, true
				if model.TrimSyntaxSpace(owner, model.DefaultSyntaxPolicy()) != "" {
					_, _, constants, scopeKnown = a.functionScope(owner)
				}
				if !scopeKnown {
					continue
				}
				visitSemanticCallExecution(&store, id, false, constants, a.names.Variable, &execution)
				if !a.matchSemanticCallExecution(source, detail.Calls, operand.Text, refs, execution) {
					continue
				}
				for index, ref := range refs {
					if execution[index].excluded {
						a.result.Expressions[ref].Excluded = true
					}
				}
			}
		}
	}
}

func semanticCallSyntaxPolicy(settings model.RuntimeSettings) (model.SyntaxPolicy, bool) {
	if settings.Loaded && !settings.SystemAllowFullSpace.Known() {
		return model.SyntaxPolicy{}, false
	}
	policy := model.DefaultSyntaxPolicy()
	if settings.Loaded {
		policy.AllowFullWidthSpace = settings.SystemAllowFullSpace != model.TriDisabled
		switch strings.ToLower(strings.TrimSpace(settings.Engine)) {
		case "emuera-em":
			policy.Markers = model.SourceMarkersModern
		case "emuera-1824":
			policy.Markers = model.SourceMarkersLegacy
		case "common":
			policy.Markers = model.SourceMarkersCommon
		}
		policy.CaseSensitive = settings.IgnoreCase == model.TriDisabled
		policy.CommandCaseSensitive = settings.FunctionCaseSensitive()
	}
	return policy, true
}

func (a *projectAnalyzer) expressionReferencesInOperand(indices []int, operand model.TextRef) []int {
	var refs []int
	for _, index := range indices {
		ref := &a.result.Expressions[index]
		if !containedCallSpan(operand, ref.CallText) {
			continue
		}
		refs = append(refs, index)
	}
	return refs
}

func (a *projectAnalyzer) matchSemanticCallExecution(
	source model.SourceFile,
	calls model.ExpressionCallRange,
	operand model.TextRef,
	refs []int,
	execution []semanticCallExecution,
) bool {
	var records []model.ExpressionCallRecord
	for _, call := range source.IR.ExpressionCalls(calls) {
		if containedCallSpan(operand, call.Text) {
			records = append(records, call)
		}
	}
	if len(records) != len(refs) || len(execution) != len(refs) {
		return false
	}
	for index, record := range records {
		recordName := a.names.Function(source.IR.Symbol(record.Target))
		executionName := a.names.Function(execution[index].name)
		if recordName == "" || executionName == "" || recordName != executionName {
			return false
		}
		ref := a.result.Expressions[refs[index]]
		if ref.CallText != record.Text {
			return false
		}
	}
	return true
}

func visitSemanticCallExecution(
	store *model.ExprStore,
	id model.ExprID,
	excluded bool,
	constants map[string]int,
	normalize func(string) string,
	out *[]semanticCallExecution,
) {
	node, ok := store.Node(id)
	if !ok {
		return
	}
	switch node.Kind {
	case model.ExprCall:
		*out = append(*out, semanticCallExecution{name: store.Symbol(node.Symbol()), excluded: excluded})
		for _, child := range store.Args(node) {
			visitSemanticCallExecution(store, child, excluded, constants, normalize, out)
		}
	case model.ExprArray:
		for _, child := range store.Args(node) {
			visitSemanticCallExecution(store, child, excluded, constants, normalize, out)
		}
	case model.ExprUnary:
		visitSemanticCallExecution(store, node.Left, excluded, constants, normalize, out)
	case model.ExprBinary:
		visitSemanticCallExecution(store, node.Left, excluded, constants, normalize, out)
		value, known := constantExecutionInteger(store, node.Left, constants, normalize)
		op := store.Symbol(node.Symbol())
		_, skip := contracts.ShortCircuit(op, value, known)
		visitSemanticCallExecution(store, node.Right, excluded || skip, constants, normalize, out)
	case model.ExprConditional:
		visitSemanticCallExecution(store, node.Left, excluded, constants, normalize, out)
		value, known := constantExecutionInteger(store, node.Left, constants, normalize)
		visitSemanticCallExecution(store, node.Right, excluded || known && value == 0, constants, normalize, out)
		visitSemanticCallExecution(store, node.Third, excluded || known && value != 0, constants, normalize, out)
	}
}

func constantExecutionInteger(store *model.ExprStore, id model.ExprID, constants map[string]int, normalize func(string) string) (int, bool) {
	node, ok := store.Node(id)
	if !ok {
		return 0, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return node.Integer(), true
	case model.ExprName:
		value, known := constants[normalize(store.Symbol(node.Symbol()))]
		return value, known
	case model.ExprUnary:
		value, known := constantExecutionInteger(store, node.Left, constants, normalize)
		if !known {
			return 0, false
		}
		switch store.Symbol(node.Symbol()) {
		case "+":
			return value, true
		case "-":
			if value == expr.MinInteger() {
				return 0, false
			}
			return -value, true
		case "!":
			return expr.Bool(value == 0), true
		case "~":
			return ^value, true
		}
	case model.ExprBinary:
		left, leftKnown := constantExecutionInteger(store, node.Left, constants, normalize)
		if value, short := contracts.ShortCircuit(store.Symbol(node.Symbol()), left, leftKnown); short {
			return value, true
		}
		if !leftKnown {
			return 0, false
		}
		right, rightKnown := constantExecutionInteger(store, node.Right, constants, normalize)
		if !rightKnown {
			return 0, false
		}
		return expr.Binary(store.Symbol(node.Symbol()), left, right)
	case model.ExprConditional:
		condition, known := constantExecutionInteger(store, node.Left, constants, normalize)
		if !known {
			return 0, false
		}
		if condition != 0 {
			return constantExecutionInteger(store, node.Right, constants, normalize)
		}
		return constantExecutionInteger(store, node.Third, constants, normalize)
	}
	return 0, false
}

func (a *projectAnalyzer) invalidBuiltinPrefix(ref model.ExpressionReference) bool {
	name := a.names.Function(ref.Target)
	if name != "GCLEAR" && name != "CBGSETBUTTONSPRITE" || len(ref.Arguments) < 2 || !a.names.FunctionKnown() || a.customBuiltin(name) {
		return false
	}
	if _, user := a.symbols.Function(name); user {
		return false
	}
	spec, exists := contracts.BuiltinView(name)
	if !exists || spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return false
	}
	value, known := methodInteger(ref, 0)
	maximum := math.MaxInt32
	if name == "CBGSETBUTTONSPRITE" {
		maximum = 0xffffff
	}
	return known && (value < 0 || value > maximum)
}

func containedCallSpan(operand, call model.TextRef) bool {
	return call.Length != 0 && operand.Store == call.Store && call.Offset >= operand.Offset && uint64(call.Offset)+uint64(call.Length) <= uint64(operand.Offset)+uint64(operand.Length)
}
