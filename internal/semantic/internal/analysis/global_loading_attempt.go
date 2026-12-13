package analysis

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
)

func (a *projectAnalyzer) attemptGlobalDeclaration(entry globalDeclarationAttempt, final, orderKnown, bindingOrderKnown bool) globalAttemptStatus {
	uncertain, loading := a.uncertainLine, a.resolvingLoadingExpr
	a.uncertainLine, a.resolvingLoadingExpr = false, true
	defer func() { a.uncertainLine, a.resolvingLoadingExpr = uncertain, loading }()
	d, ok := readDeclaration(entry.source.IR, entry.record)
	if !ok {
		return globalRejected
	}
	if entry.line.Ambiguous || entry.line.ConditionalDepth != 0 || d.Ambiguous {
		a.markUncertainGlobal(d)
		return globalUnknown
	}
	evaluator := semanticDeclarationEvaluator{constants: a.constants, names: a.names, resolve: a.resolveLoaderIntegerCall, engine: a.config.Engine, callType: a.declarationCallValueType, stringType: a.declarationExpressionStringType, definite: true, analyzer: a}
	if !check.DeclarationDimensionsAdmitted(d, false, evaluator) {
		a.declaration(entry.source, entry.line.Statement, entry.record, entry.statement, entry.at, true)
		return globalRejected
	}
	name := a.names.Variable(d.Name)
	if a.symbols.IsConditionalGlobal(name) {
		a.markUncertainGlobal(d)
		return globalUnknown
	}
	if global, exists := a.symbols.Global(name); exists {
		previous, _ := a.symbols.Declaration(name)
		if a.names.DefinitelyEqualVariable(previous.Name, d.Name) {
			first := model.Location{}
			if len(global.Evidence) > 0 {
				first = global.Evidence[0].At
			}
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: entry.at, Code: "ERA130", Message: fmt.Sprintf("duplicate global declaration %q (first declared at line %d)", name, first.Line)})
			a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: entry.line.Statement, Variable: -1})
			return globalRejected
		}
		a.markUncertainGlobal(d)
		return globalUnknown
	}
	if LoadingMayMutate(d) {
		a.constants = a.initialCompiletimeConstants(a.constants)
	}
	outcome := check.DeclarationOutcome{}
	dimensions := make([]int, 0, d.DimensionCount)
	missingFailure := false
	construct := func(source string) (initial.ConstructionState, globalAttemptStatus) {
		state, missing, checked := a.initial.LoaderConstructionReachedCalls("", source, a.constants, a.loadingNameStatus, a.loaderConstructionNode)
		if state == initial.ConstructionFault {
			return state, globalRejected
		}
		if state == initial.ConstructionUnknown && missing == check.ConstructionValid {
			return state, globalUnknown
		}
		if missing == check.ConstructionUncertain {
			return state, globalUnknown
		}
		if missing == check.ConstructionMissingName {
			if !final {
				return state, globalRetry
			}
			missingFailure = true
			outcome.ConstructionFailed = true
			outcome.ConstructionCheckedCalls = checked
			code := "ERA151"
			if outcome.DimensionsComplete {
				code = "ERA170"
			}
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: entry.at, Code: code, Message: d.Command + " expression refers to an unresolved identifier"})
			return state, globalRejected
		}
		if missing >= check.ConstructionRank {
			outcome.ConstructionFailed = true
			outcome.ConstructionCheckedCalls = checked
			return state, globalRejected
		}
		return state, globalAccepted
	}
	process := func(source string) (initial.ConstructionValue, globalAttemptStatus) {
		a.constants = declarationCompiletimeConstants(source, a.constants)
		state, status := construct(source)
		if status != globalAccepted {
			return initial.ConstructionValue{State: state}, status
		}
		if !orderKnown && loadingOrderSensitive(model.DeclarationSyntax{DimensionSource: source, DimensionCount: 1}) {
			return initial.ConstructionValue{}, globalUnknown
		}
		var value initial.ConstructionValue
		a.constants, value = a.initial.ReduceLoaderConstruction("", source, a.constants, state)
		if value.State == initial.ConstructionFault || value.State == initial.ConstructionDynamic {
			return value, globalRejected
		}
		if value.State == initial.ConstructionUnknown {
			return value, globalUnknown
		}
		return value, globalAccepted
	}

	reject := func(status globalAttemptStatus) globalAttemptStatus {
		if status == globalUnknown {
			a.markUncertainGlobal(d)
			return status
		}
		if status == globalRejected {
			if !missingFailure {
				a.validateDeclaration(d, entry.statement.Text, entry.at, true)
				checked := a.declarationOutcomes[entry.at]
				outcome.ConstructionFailed = checked.ConstructionFailed
				outcome.ConstructionCallsReached = checked.ConstructionCallsReached
				outcome.ConstructionCheckedCalls = checked.ConstructionCheckedCalls
			} else if a.declarationOutcomes == nil {
				a.declarationOutcomes = make(map[model.Location]check.DeclarationOutcome)
			}
			a.declarationOutcomes[entry.at] = outcome
			a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: entry.line.Statement, Variable: -1})
			a.expressionReferences(entry.source, entry.line.Statement, entry.record, entry.statement, entry.at)
		}
		return status
	}
	for i := 0; i < d.DimensionCount; i++ {
		outcome.DimensionsReached++
		source := d.Dimension(i)
		if strings.TrimSpace(source) == "" {
			if d.Has(model.DeclarationRef) {
				dimensions = append(dimensions, 0)
				continue
			}
			return reject(globalRejected)
		}
		value, status := process(source)
		if status != globalAccepted {
			return reject(status)
		}
		if !value.Known {
			return reject(globalUnknown)
		}
		if value.String || d.Has(model.DeclarationRef) && value.Value != 0 || !d.Has(model.DeclarationRef) && (value.Value < 1 || value.Value > 1_000_000) {
			before := len(a.result.Candidates)
			status := reject(globalRejected)
			if len(a.result.Candidates) == before {
				code := "ERA151"
				if d.Has(model.DeclarationRef) || value.Value > 1_000_000 {
					code = "ERA170"
				}
				a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: entry.at, Code: code, Message: d.Command + " has an invalid dimension"})
			}
			return status
		}
		dimensions = append(dimensions, value.Value)
	}
	outcome.DimensionsComplete = true
	if d.DimensionCount > 3 || d.Has(model.DeclarationCharaData) && d.DimensionCount > 2 || d.Has(model.DeclarationConst) && !d.HasInitializer {
		return reject(globalRejected)
	}
	if len(dimensions) == 0 {
		if d.HasInitializer {
			dimensions = []int{check.InitializerCount(d)}
		} else {
			dimensions = []int{1}
		}
	}
	n := check.InitializerCount(d)
	if d.HasInitializer && (n == 0 || d.Has(model.DeclarationRef) || d.Has(model.DeclarationCharaData) || d.DimensionCount > 1) {
		return reject(globalRejected)
	}
	for i := 0; i < n; i++ {
		source := d.Initializer(i)
		if strings.TrimSpace(source) == "" {
			outcome.InitializersConstructed++
			continue
		}
		if model.ExpressionContainsNativeInvalidNumericLiteral(source) || model.ExpressionHasUnexpectedTrailingSource(source) {
			return reject(globalRejected)
		}
		outcome.InitializersConstructed++
		_, status := construct(source)
		if status != globalAccepted {
			return reject(status)
		}
		if !orderKnown && loadingOrderSensitive(model.DeclarationSyntax{InitializerSource: source, InitializerCount: 1}) {
			return reject(globalUnknown)
		}
	}
	outcome.InitializerComplete = true
	if d.HasInitializer && (n > dimensions[0] || d.Has(model.DeclarationConst) && d.DimensionCount == 1 && n != dimensions[0]) {
		return reject(globalRejected)
	}
	values := make([]initial.ConstructionValue, 0, n)
	for i := 0; i < n; i++ {
		outcome.InitializersReduced++
		if strings.TrimSpace(d.Initializer(i)) == "" {
			return reject(globalRejected)
		}
		value, status := process(d.Initializer(i))
		if status != globalAccepted {
			return reject(status)
		}
		if value.String != (d.Command == "#DIMS") {
			return reject(globalRejected)
		}
		values = append(values, value)
	}
	if d.Has(model.DeclarationRef) {
		return reject(globalRejected)
	}
	total := 1
	for _, dimension := range dimensions {
		if total > 1_000_000/dimension {
			return reject(globalRejected)
		}
		total *= dimension
	}
	if check.DeclarationRequiresBinarySave(d, false) && a.loader.Runtime.SystemSaveInBinary == model.TriDisabled {
		return reject(globalRejected)
	}
	if check.DeclarationRequiresBinarySave(d, false) && (!a.loader.Runtime.Loaded || a.loader.Runtime.SystemSaveInBinary == model.TriUnknown) {
		if a.declarationOutcomes == nil {
			a.declarationOutcomes = make(map[model.Location]check.DeclarationOutcome)
		}
		a.declarationOutcomes[entry.at] = outcome
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: entry.line.Statement, Variable: -1})
		a.expressionReferences(entry.source, entry.line.Statement, entry.record, entry.statement, entry.at)
		a.markPossibleUserTables(d.Name)
		a.uncertainLine = true
		a.markConditionalDeclaration(d)
		a.uncertainLine = false
		return globalUnknown
	}
	global := model.GlobalSymbol{
		Name: name, Character: d.Has(model.DeclarationCharaData), Known: !d.Has(model.DeclarationCharaData),
		SaveData: d.Has(model.DeclarationSaveData), Count: 1, Dimensions: dimensions,
		String: d.Command == "#DIMS", Constant: d.Has(model.DeclarationConst),
		Evidence: []model.DeclarationEvidence{{At: entry.at, Source: entry.statement.Text}},
	}
	if global.Constant && !global.String && len(values) == 1 && values[0].Known {
		global.ConstValue, global.ConstKnown = values[0].Value, true
	}
	a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: entry.line.Statement, Valid: true, Variable: -1})
	a.symbols.AddGlobal(global)
	a.syncSymbolResult()
	a.symbols.SetDeclarationAt(name, d, entry.at)
	if global.ConstKnown {
		a.constants[name] = global.ConstValue
		a.globalConstants[name] = global.ConstValue
	}
	if a.declarationOutcomes == nil {
		a.declarationOutcomes = make(map[model.Location]check.DeclarationOutcome)
	}
	a.declarationOutcomes[entry.at] = outcome
	a.expressionReferences(entry.source, entry.line.Statement, entry.record, entry.statement, entry.at)
	facts := initial.GlobalInitialization{}
	if global.String {
		if value, known := a.declarationStringConstant(d); known && !LoadingMayMutate(d) {
			facts.String = &value
			a.stringConstants[name] = value
		}
	} else if !global.Character && len(dimensions) == 1 {
		if len(dimensions) == 1 && dimensions[0] == 1 {
			v := initial.NumericFact{Known: true, Exact: true}
			if len(values) > 0 {
				v.Value = values[0].Value
				v.Known = true
				v.Exact = values[0].Known
			}
			facts.Scalar = &v
		} else {
			v := initial.ArraySnapshot{Zero: !d.HasInitializer, Tail: len(values), HasTail: d.HasInitializer, Known: map[int]bool{}, Values: map[int]int{}}
			for i, value := range values {
				v.Known[i] = true
				if value.Known {
					v.Values[i] = value.Value
				}
			}
			facts.Array = &v
		}
	}
	a.initial.RecordInitializedGlobal(initialGlobalDeclaration(global, d, name, entry.at), facts)
	a.bindRegisteredUserTables(d.Name, dimensions, true, bindingOrderKnown)
	return globalAccepted
}

func loadingOrderSensitive(d model.DeclarationSyntax) bool {
	sensitive := false
	check := func(source string) bool {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
		if !ok {
			sensitive = true
			return false
		}
		var independent func(model.ExprID) bool
		independent = func(id model.ExprID) bool {
			if id == 0 {
				return true
			}
			node, ok := store.Node(id)
			if !ok {
				return false
			}
			switch node.Kind {
			case model.ExprInteger:
				return true
			case model.ExprString:
				return !node.FormattedDynamic()
			case model.ExprUnary, model.ExprBinary, model.ExprConditional:
				return independent(node.Left) && independent(node.Right) && independent(node.Third)
			case model.ExprCall:
				spec, ok := contracts.BuiltinView(strings.ToUpper(store.Symbol(node.Symbol())))
				if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.Effect != contracts.BuiltinPure || !spec.Foldable {
					return false
				}
				for _, child := range store.ExprArgs(node) {
					if !independent(child) {
						return false
					}
				}
				return true
			default:
				return false
			}
		}
		sensitive = !independent(id)
		return !sensitive
	}
	d.EachDimension(check)
	if !sensitive {
		d.EachInitializer(check)
	}
	return sensitive
}

func (a *projectAnalyzer) markUncertainGlobal(d model.DeclarationSyntax) {
	if LoadingMayMutate(d) {
		a.constants = a.initialCompiletimeConstants(a.constants)
		widen := func(source string) bool {
			if strings.TrimSpace(source) != "" {
				a.initial.WidenLoaderExpression("", source, a.constants)
				a.initial.WidenLoaderExpression("", source, a.globalConstants)
			}
			return true
		}
		d.EachDimension(widen)
		d.EachInitializer(widen)
	}
	a.markPossibleUserTables(d.Name)
	uncertain := a.uncertainLine
	a.uncertainLine = true
	a.markConditionalDeclaration(d)
	a.uncertainLine = uncertain
}

func LoadingMayMutate(d model.DeclarationSyntax) bool {
	mutates := false
	check := func(source string) bool {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
		if !ok {
			mutates = true
			return false
		}
		var visit func(model.ExprID)
		visit = func(id model.ExprID) {
			if id == 0 || mutates {
				return
			}
			node, ok := store.Node(id)
			if !ok {
				mutates = true
				return
			}
			if node.Kind == model.ExprUnary {
				op := store.Symbol(node.Symbol())
				mutates = op == "++" || op == "--" || op == "++post" || op == "--post"
			}
			if node.Kind == model.ExprString && node.FormattedDynamic() {
				mutates = true
			}
			if node.Kind == model.ExprCall {
				spec, known := contracts.BuiltinView(strings.ToUpper(store.Symbol(node.Symbol())))
				mutates = !known || spec.Effect == contracts.BuiltinEngineWrite || spec.Effect == contracts.BuiltinResourceWrite
			}
			if node.Kind == model.ExprCall || node.Kind == model.ExprArray {
				for _, child := range store.ExprArgs(node) {
					visit(child)
				}
			} else {
				for _, child := range node.Children() {
					visit(child)
				}
			}
		}
		visit(id)
		return !mutates
	}
	d.EachDimension(check)
	if !mutates {
		d.EachInitializer(check)
	}
	return mutates
}

func (a *projectAnalyzer) loadingNameStatus(raw string) int {
	if a.names.LegacyCultureAmbiguous(raw) || a.names.Runtime().CommonFold && model.CommonFoldAmbiguous(raw) {
		return 2
	}
	name := a.names.Variable(raw)
	if name == "__INT_MAX__" || name == "__INT_MIN__" {
		return 0
	}
	if _, ok := a.constants[name]; ok {
		return 0
	}
	if _, ok := a.symbols.Global(name); ok {
		return 0
	}
	if _, ok := contracts.SystemVariable(name); ok {
		return 0
	}
	if a.symbols.IsConditionalGlobal(name) || !a.loaderNamesComplete() || !a.names.VariableKnown() {
		return 2
	}
	return 1
}
