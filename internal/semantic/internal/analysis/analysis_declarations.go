package analysis

import (
	"fmt"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

func (a *projectAnalyzer) declaration(source model.SourceFile, statementID model.StatementID, record model.StatementRecord, statement model.Statement, at model.Location, erh bool) {
	declaration, ok := readDeclaration(source.IR, record)
	if !ok {
		return
	}
	if record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) != 0 {
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{
			Statement: statementID, Valid: false, Variable: -1,
		})
		return
	}
	if declaration.Ambiguous {
		if ambiguousDeclarationDispatch(declaration, statement.Text) {
			a.commonDeclarationDiagnostics(declaration, at)
		}
		if a.current != nil && a.initial != nil && ambiguousDeclarationKeyword(declaration, statement.Text) {
			possible := a.possibleDeclarationOutcome(declaration, at)
			a.widenConditionalPrivate(declaration, possible)
			a.recordPrivateEffects(at.File, declaration, possible)
		}
		wasUncertain := a.uncertainLine
		a.uncertainLine = true
		a.markConditionalDeclaration(declaration)
		if localSizeDeclaration(declaration.Command) {
			a.markConditionalName("LOCAL", false)
			a.markConditionalName("LOCALS", false)
		}
		a.uncertainLine = wasUncertain
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: statementID, Variable: -1})
		return
	}
	if a.uncertainLine {
		evaluator := semanticDeclarationEvaluator{names: a.names, engine: a.config.Engine, definite: true}
		reserved := a.current == nil && evaluator.ReservedIdentifier(declaration.Name) || a.current != nil && evaluator.ReservedPrivateIdentifier(declaration.Name)
		if reserved {
			a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: statementID, Variable: -1})
			return
		}
		a.markConditionalDeclaration(declaration)
		_, _ = a.validateDeclaration(declaration, statement.Text, at, erh)
		if a.current != nil && a.initial != nil {
			a.widenConditionalPrivate(declaration, a.declarationOutcomes[at])
			a.recordPrivateEffects(at.File, declaration, a.declarationOutcomes[at])
		}
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{
			Statement: statementID, Valid: false,
		})
		return
	}
	valid, ignored := a.validateDeclaration(declaration, statement.Text, at, erh)
	if a.current != nil && !ignored {
		a.recordPrivateEffects(at.File, declaration, a.declarationOutcomes[at])
	}
	unknownSize := false
	if valid && !ignored && localSizeDeclaration(declaration.Command) {
		evaluator := semanticDeclarationEvaluator{constants: a.constants, names: a.names, resolve: a.resolveLoaderIntegerCall}
		if _, known := evaluator.Integer(declaration.Size); !known && !a.declarationOutcomes[at].SizeValueKnown {
			unknownSize = true
		}
	}
	if a.declarationOutcomes[at].AdmissionUnknown {
		wasUncertain := a.uncertainLine
		a.uncertainLine = true
		a.markConditionalDeclaration(declaration)
		a.uncertainLine = wasUncertain
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: statementID, Variable: -1})
		return
	}
	if a.current != nil && valid && !unknownSize && !ignored && a.initial != nil && (declaration.Command == "#DIM" || declaration.Command == "#DIMS") {
		a.initial.MarkPrivateReplayed(at)
	}
	if unknownSize {
		wasUncertain := a.uncertainLine
		a.uncertainLine = true
		defaultDeclarationName(&declaration)
		a.markConditionalName(declaration.Name, false)
		a.uncertainLine = wasUncertain
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: statementID, Variable: -1})
		return
	}
	if valid && check.DeclarationRequiresBinarySave(declaration, a.current != nil) && (!a.loader.Runtime.Loaded || a.loader.Runtime.SystemSaveInBinary == model.TriUnknown) {
		wasUncertain := a.uncertainLine
		a.uncertainLine = true
		a.markConditionalDeclaration(declaration)
		a.uncertainLine = wasUncertain
		a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{Statement: statementID, Variable: -1})
		return
	}
	statusIndex := len(a.result.Declarations)
	a.result.Declarations = append(a.result.Declarations, model.DeclarationStatus{
		Statement: statementID, Valid: valid && !ignored, Variable: -1,
	})
	defaultDeclarationName(&declaration)
	if declaration.Name == "" || ignored {
		return
	}
	if !valid {
		return
	}
	a.clearConditionalName(declaration.Name, declaration.Has(model.DeclarationGlobal) || declaration.Has(model.DeclarationCharaData))
	name := a.names.Variable(declaration.Name)
	switch a.trackDeclaration(name, declaration.Name, declaration.Command, at, true) {
	case declarationDuplicate:
		a.recordDuplicateLocalDeclaration(name, declaration, statement.Text, at)
		return
	case declarationAmbiguous:
		a.recordAmbiguousLocalDeclaration(name, declaration, statement.Text, at)
		return
	}
	projectGlobal := a.function == "" && erh
	dimensions, unknown := a.declarationDimensions(declaration)
	if outcome := a.declarationOutcomes[at]; outcome.SizeValueKnown {
		dimensions, unknown = []int{outcome.SizeValue}, false
	} else if len(outcome.Dimensions) == declaration.DimensionCount && len(outcome.Dimensions) > 0 {
		dimensions, unknown = append([]int(nil), outcome.Dimensions...), false
	}
	symbol := a.declarationSymbol(statementID, declaration, dimensions, unknown, statement.Text, at)
	if projectGlobal {
		a.recordGlobalDeclaration(name, declaration, symbol, dimensions, unknown, statement.Text, at)
		return
	}
	a.localDeclarations = append(a.localDeclarations, semanticLocalDeclaration{
		owner: a.names.FunctionDefinitionOrFunction(a.function), path: model.NormalizeLazyPath("", at.File),
		name: name, declaration: declaration, at: at, unknown: unknown,
	})
	a.recordLocalInitialDeclaration(name, declaration, symbol, dimensions, unknown, at)
	if a.mergeLocalDeclaration(name, declaration, symbol, statement.Text, statusIndex, valid) {
		a.symbols.InvalidateScopeConstants(a.function, at.File)
		if value, known := a.declarationStringConstant(declaration); known {
			a.stringConstants[name] = value
		}
		return
	}
	a.publishVariable(name, symbol, statusIndex)
	if value, known := a.declarationStringConstant(declaration); known {
		a.stringConstants[name] = value
	}
}

func (a *projectAnalyzer) possibleDeclarationOutcome(d model.DeclarationSyntax, at model.Location) check.DeclarationOutcome {
	evaluator := semanticDeclarationEvaluator{constants: a.constants, names: a.names, resolve: a.resolveLoaderIntegerCall, engine: a.config.Engine, callType: a.declarationCallValueType, stringType: a.declarationExpressionStringType, analyzer: a}
	_, _, left := check.CheckDeclarationOutcome(at, d, a.current != nil, evaluator)
	if d.Command == "#DIMS" {
		d.Command = "#DIM"
	} else {
		d.Command = "#LOCALSSIZE"
	}
	_, _, right := check.CheckDeclarationOutcome(at, d, a.current != nil, evaluator)
	return check.DeclarationOutcome{DimensionsReached: max(left.DimensionsReached, right.DimensionsReached), DimensionReductionReached: left.DimensionReductionReached || right.DimensionReductionReached, InitializersReduced: max(left.InitializersReduced, right.InitializersReduced), SizeReductionReached: left.SizeReductionReached || right.SizeReductionReached}
}

func (a *projectAnalyzer) recordPrivateEffects(path string, d model.DeclarationSyntax, outcome check.DeclarationOutcome) {
	var sources []string
	if outcome.SizeReductionReached {
		sources = append(sources, d.Size)
	}
	dimensionLimit := max(outcome.DimensionsReached, outcome.DimensionsPossible)
	for i := 0; i < dimensionLimit && i < d.DimensionCount; i++ {
		if outcome.DimensionsPossible == 0 && i == outcome.DimensionsReached-1 && !outcome.DimensionReductionReached {
			break
		}
		sources = append(sources, d.Dimension(i))
	}
	for i := 0; i < max(outcome.InitializersReduced, outcome.InitializersPossible) && i < d.InitializerCount; i++ {
		sources = append(sources, d.Initializer(i))
	}
	for _, source := range sources {
		if !LoadingMayMutate(model.DeclarationSyntax{InitializerSource: source, InitializerCount: 1}) {
			continue
		}
		if a.uncertainLine || outcome.AdmissionUnknown || outcome.DimensionsPossible != 0 || outcome.InitializersPossible != 0 {
			if a.privateReplayUncertain == nil {
				a.privateReplayUncertain = make(map[string]bool)
			}
			a.privateReplayUncertain[path] = true
		}
		if a.privateLoaderEffects == nil {
			a.privateLoaderEffects = make(map[string][]string)
		}
		a.privateLoaderEffects[path] = append(a.privateLoaderEffects[path], source)
	}
}

func uniquePrivateDeclarationFile(project model.Project) string {
	if len(project.LoaderFacts().RepeatedSources) == 0 {
		return ""
	}
	owner := ""
	for _, source := range project.SourceView() {
		if isHeader(source) {
			continue
		}
		if source.SourceSetAmbiguous || source.DecodingAmbiguous || source.LoaderEffectsOpaque {
			return ""
		}
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			if line.Ambiguous || line.ConditionalDepth != 0 {
				return ""
			}
			switch source.StatementAt(line.Statement).Command {
			case "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE":
				if owner != "" && owner != source.Path {
					return ""
				}
				owner = source.Path
			}
		}
	}
	return owner
}

func (a *projectAnalyzer) replayPrivateFile(project model.Project, source model.SourceFile, onlyDeclarationFile bool) {
	count := a.loader.RepeatedSources[source.Path]
	if count < 2 || source.SourceSetAmbiguous {
		return
	}
	exact := onlyDeclarationFile && strings.EqualFold(a.config.Engine, "emuera-em") && project.SourcesComplete() && !project.SourceSetAmbiguous() && !a.privateReplayUncertain[source.Path] && len(a.privateLoaderEffects[source.Path]) == 1
	declarations := 0
	for _, line := range source.Lines {
		if !line.Analyze || line.Statement == 0 {
			continue
		}
		if line.Ambiguous || line.ConditionalDepth != 0 {
			exact = false
		}
		statement := source.StatementAt(line.Statement)
		switch statement.Command {
		case "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE":
			declarations++
		}
	}
	exact = exact && declarations == 1
	for _, expression := range a.privateLoaderEffects[source.Path] {
		if !exact {
			a.initial.WidenLoaderExpression("", expression, a.globalConstants)
			continue
		}
		for i := 1; i < count; i++ {
			a.globalConstants, _ = a.initial.ApplyLoaderConstructionMutation("", expression, a.globalConstants)
		}
	}
}

func (a *projectAnalyzer) widenUnorderedPrivateEffects() {
	if !a.loader.SourceOrderAmbiguous {
		return
	}
	files := make(map[string]bool, len(a.privateLoaderEffects)+len(a.privatePotentialEffects))
	for path := range a.privateLoaderEffects {
		files[path] = true
	}
	for path := range a.privatePotentialEffects {
		files[path] = true
	}
	if len(files) < 2 || a.privateEffectOrigins == nil && knownHeaderOrder(files, a.loader.Runtime.SortWithFilename) {
		return
	}
	for path := range files {
		dependent := a.privateEffectOrigins == nil || a.privateReadUnknown[path] || a.privateOpaqueOrigin.foreign(path) || a.privateResourceOrigin.foreign(path)
		for name := range a.privateReads[path] {
			if a.privateEffectOrigins[name].foreign(path) {
				dependent = true
				break
			}
		}
		if !dependent {
			continue
		}
		seen := make(map[string]bool)
		for _, sources := range [][]string{a.privateLoaderEffects[path], a.privatePotentialEffects[path]} {
			for _, source := range sources {
				if !seen[source] {
					a.initial.WidenLoaderExpression("", source, a.globalConstants)
					seen[source] = true
				}
			}
		}
	}
}

type privateEffectOrigin struct {
	file     string
	multiple bool
}

func (o *privateEffectOrigin) add(file string) {
	if o.file == "" {
		o.file = file
	} else if o.file != file {
		o.multiple = true
	}
}
func (o privateEffectOrigin) foreign(file string) bool {
	return o.file != "" && (o.multiple || o.file != file)
}

func (a *projectAnalyzer) privateOrderReads(source string) (map[string]bool, bool) {
	if _, opaque, resources := a.initial.LoaderExpressionEffects("", source); opaque || resources {
		return nil, false
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return nil, false
	}
	reads := make(map[string]bool)
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if id == 0 {
			return false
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
		case model.ExprName, model.ExprArray:
			raw := store.Symbol(node.Symbol())
			name, known := a.names.Runtime().Normalize(model.NameVariables, raw)
			if !known || name == "" || !a.loaderNamesComplete() || a.symbols.IsConditionalGlobal(name) {
				return false
			}
			if global, found := a.symbols.Global(name); found {
				if !global.Known || global.Count != 1 || global.Character || global.UnknownArray {
					return false
				}
			} else if spec, found := contracts.SystemVariable(name); !found || spec.Storage == contracts.VariableCharacter || !systemCompiletimeConstant(spec) {
				return false
			}
			reads[name] = true
		case model.ExprCall:
			name, known := a.names.Runtime().Normalize(model.NameFunctions, store.Symbol(node.Symbol()))
			args := store.ExprArgs(node)
			if !known {
				return false
			}
			switch name {
			case "GETNUM":
				if len(args) < 2 || len(args) > 3 {
					return false
				}
				key, ok := store.Node(args[1])
				if !ok || key.Kind != model.ExprString || key.FormattedDynamic() {
					return false
				}
			case "ABS", "CBRT", "EXPONENT", "INRANGE", "LIMIT", "LOG", "LOG10", "MAX", "MIN", "POWER", "SIGN", "SQRT", "TOINT":
				spec, ok := contracts.BuiltinView(name)
				if !ok || spec.Effect != contracts.BuiltinPure || spec.Writes != 0 || !contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
					return false
				}
			default:
				return false
			}
		case model.ExprUnary, model.ExprBinary, model.ExprConditional:
		default:
			return false
		}
		if node.Kind == model.ExprCall || node.Kind == model.ExprArray {
			for _, child := range store.ExprArgs(node) {
				if !visit(child) {
					return false
				}
			}
		} else {
			for _, child := range node.Children() {
				if child != 0 && !visit(child) {
					return false
				}
			}
		}
		return true
	}
	return reads, visit(id)
}

func (a *projectAnalyzer) collectPossiblePrivateFileEffects(project model.Project) {
	if !a.loader.SourceOrderAmbiguous {
		return
	}
	files := make(map[string]bool)
	for _, source := range project.SourceView() {
		if !isHeader(source) && !source.SourceSetAmbiguous {
			files[source.Path] = true
		}
	}
	if len(files) < 2 || knownHeaderOrder(files, a.loader.Runtime.SortWithFilename) {
		return
	}
	a.privateEffectOrigins = make(map[string]privateEffectOrigin)
	a.privatePotentialEffects = make(map[string][]string)
	a.privateReads = make(map[string]map[string]bool)
	a.privateReadUnknown = make(map[string]bool)
	for _, source := range project.SourceView() {
		if !files[source.Path] {
			continue
		}
		header := false
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			if statement.Kind == model.StatementFunction {
				header = true
				continue
			}
			if header && line.Ambiguous {
				a.privateReadUnknown[source.Path] = true
				a.privateOpaqueOrigin.add(source.Path)
				if _, exists := a.privatePotentialEffects[source.Path]; !exists {
					a.privatePotentialEffects[source.Path] = nil
				}
			}
			if statement.Kind != model.StatementDirective {
				header = false
				continue
			}
			if !header {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok {
				continue
			}
			d, ok := readDeclaration(source.IR, record)
			if !ok {
				continue
			}
			add := func(value string) bool {
				if strings.TrimSpace(value) == "" {
					return true
				}
				reads, known := a.privateOrderReads(value)
				if !known {
					a.privateReadUnknown[source.Path] = true
				} else {
					if a.privateReads[source.Path] == nil {
						a.privateReads[source.Path] = make(map[string]bool)
					}
					for name := range reads {
						a.privateReads[source.Path][name] = true
					}
				}
				if !LoadingMayMutate(model.DeclarationSyntax{InitializerSource: value, InitializerCount: 1}) {
					return true
				}
				if !known {
					a.privateOpaqueOrigin.add(source.Path)
				}
				a.privatePotentialEffects[source.Path] = append(a.privatePotentialEffects[source.Path], value)
				targets, all, resources := a.initial.LoaderExpressionEffects("", value)
				for name := range targets {
					name = a.names.Variable(name)
					origin := a.privateEffectOrigins[name]
					origin.add(source.Path)
					a.privateEffectOrigins[name] = origin
				}
				if all {
					a.privateOpaqueOrigin.add(source.Path)
				}
				if resources {
					a.privateResourceOrigin.add(source.Path)
				}
				return true
			}
			d.EachDimension(add)
			d.EachInitializer(add)
			if localSizeDeclaration(d.Command) {
				add(d.Size)
			}
		}
	}
}

func (a *projectAnalyzer) beginPrivateFile(path string) {
	a.privateCurrentFile = path
	a.privateCheckedTargets = nil
	if a.privateReadUnknown[path] {
		for name, origin := range a.privateEffectOrigins {
			if origin.foreign(path) {
				a.initial.WidenLoaderTarget(name, a.globalConstants)
			}
		}
	}
	if a.privateOpaqueOrigin.foreign(path) {
		a.initial.WidenLoaderState(a.globalConstants)
	}
	if a.privateResourceOrigin.foreign(path) {
		a.initial.MarkLoaderResourcesUnknown()
	}
}

func (a *projectAnalyzer) widenPrivateTarget(raw string) bool {
	name := a.names.Variable(raw)
	if !a.privateEffectOrigins[name].foreign(a.privateCurrentFile) {
		return false
	}
	if a.privateCheckedTargets == nil {
		a.privateCheckedTargets = make(map[string]bool)
	}
	if a.privateCheckedTargets[name] {
		return false
	}
	a.privateCheckedTargets[name] = true
	if global, ok := a.symbols.Global(name); ok && global.Constant {
		return false
	}
	if spec, ok := contracts.SystemVariable(name); ok && systemCompiletimeConstant(spec) {
		return false
	}
	a.initial.WidenLoaderTarget(name, a.globalConstants)
	delete(a.constants, name)
	return true
}

func (a *projectAnalyzer) widenConditionalPrivate(declaration model.DeclarationSyntax, outcome check.DeclarationOutcome) {
	widen := func(source string) {
		if strings.TrimSpace(source) == "" {
			return
		}
		a.initial.WidenLoaderExpression("", source, a.constants)
	}
	if outcome.SizeReductionReached {
		widen(declaration.Size)
		return
	}
	for i := 0; i < outcome.DimensionsReached && i < declaration.DimensionCount; i++ {
		if i == outcome.DimensionsReached-1 && !outcome.DimensionReductionReached {
			break
		}
		widen(declaration.Dimension(i))
	}
	for i := 0; i < outcome.InitializersReduced && i < declaration.InitializerCount; i++ {
		widen(declaration.Initializer(i))
	}
}

func ambiguousDeclarationDispatch(declaration model.DeclarationSyntax, source string) bool {
	return !model.CommonFoldAmbiguous(declaration.Name) && ambiguousDeclarationKeyword(declaration, source)
}

func ambiguousDeclarationKeyword(declaration model.DeclarationSyntax, source string) bool {
	if !declaration.Ambiguous {
		return false
	}
	fields := model.NewWhitespaceFieldCursor(source)
	word, _, _, ok := fields.Next()
	return ok && word != declaration.Command && model.OrdinalIgnoreCaseFold(word) == declaration.Command && (declaration.Command == "#DIMS" || declaration.Command == "#LOCALSIZE")
}

func (a *projectAnalyzer) commonDeclarationDiagnostics(declaration model.DeclarationSyntax, at model.Location) {
	evaluator := semanticDeclarationEvaluator{constants: a.constants, names: a.names, resolve: a.resolveLoaderIntegerCall, engine: a.config.Engine, callType: a.declarationCallValueType, stringType: a.declarationExpressionStringType, definite: !a.uncertainLine, analyzer: a}
	first, _, firstOutcome := check.CheckDeclarationOutcome(at, declaration, a.current != nil, evaluator)
	other := declaration
	if declaration.Command == "#DIMS" {
		other.Command = "#DIM"
	} else {
		other.Command = "#LOCALSSIZE"
	}
	second, _, secondOutcome := check.CheckDeclarationOutcome(at, other, a.current != nil, evaluator)
	if a.declarationOutcomes == nil {
		a.declarationOutcomes = make(map[model.Location]check.DeclarationOutcome)
	}
	a.declarationOutcomes[at] = check.DeclarationOutcome{
		DimensionsReached:         min(firstOutcome.DimensionsReached, secondOutcome.DimensionsReached),
		DimensionsComplete:        firstOutcome.DimensionsComplete && secondOutcome.DimensionsComplete,
		DimensionReductionReached: firstOutcome.DimensionReductionReached && secondOutcome.DimensionReductionReached,
		InitializersConstructed:   min(firstOutcome.InitializersConstructed, secondOutcome.InitializersConstructed),
		InitializersReduced:       min(firstOutcome.InitializersReduced, secondOutcome.InitializersReduced),
		InitializerComplete:       firstOutcome.InitializerComplete && secondOutcome.InitializerComplete,
		ConstructionFailed:        firstOutcome.ConstructionFailed && secondOutcome.ConstructionFailed,
		ConstructionCallsReached:  min(firstOutcome.ConstructionCallsReached, secondOutcome.ConstructionCallsReached),
		SizeReductionReached:      firstOutcome.SizeReductionReached && secondOutcome.SizeReductionReached,
	}
	if outcome := a.declarationOutcomes[at]; outcome.ConstructionFailed {
		for _, call := range firstOutcome.ConstructionCheckedCalls {
			if slices.Contains(secondOutcome.ConstructionCheckedCalls, call) {
				outcome.ConstructionCheckedCalls = append(outcome.ConstructionCheckedCalls, call)
			}
		}
		a.declarationOutcomes[at] = outcome
	}
	for _, left := range first {
		for _, right := range second {
			if left.Code == right.Code && strings.TrimPrefix(left.Message, declaration.Command) == strings.TrimPrefix(right.Message, other.Command) {
				a.result.Candidates = append(a.result.Candidates, left)
				break
			}
		}
	}
}

func readDeclaration(reader model.IRReader, record model.StatementRecord) (model.DeclarationSyntax, bool) {
	detail, ok := reader.StatementDetail(record.Detail)
	if !ok {
		return model.DeclarationSyntax{}, false
	}
	declaration, ok := reader.Declaration(detail.Declaration)
	return declaration, ok && declaration.Recognized
}

func (a *projectAnalyzer) validateDeclaration(declaration model.DeclarationSyntax, source string, at model.Location, erh bool) (bool, bool) {
	if localSizeDeclaration(declaration.Command) && a.names.EventFunction(a.function) && strings.TrimSpace(declaration.Size) != "" {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA182", Message: declaration.Command + " is ignored on an event function",
		})
		return true, true
	}
	issues, valid, outcome := check.CheckDeclarationOutcome(at, declaration, a.current != nil, semanticDeclarationEvaluator{
		constants: a.constants, names: a.names, resolve: a.resolveLoaderIntegerCall, engine: a.config.Engine,
		callType: a.declarationCallValueType, stringType: a.declarationExpressionStringType,
		definite: !a.uncertainLine, analyzer: a, reducePrivate: !a.uncertainLine && a.current != nil,
	})
	if a.declarationOutcomes == nil {
		a.declarationOutcomes = make(map[model.Location]check.DeclarationOutcome)
	}
	a.declarationOutcomes[at] = outcome
	a.result.Candidates = append(a.result.Candidates, issues...)
	if valid && erh && declaration.Has(model.DeclarationRef) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA213", Message: declaration.Command + " REF declarations are unimplemented by the reference header loaders",
		})
		valid = false
	}
	return valid, false
}

func defaultDeclarationName(declaration *model.DeclarationSyntax) {
	if declaration.Name != "" {
		return
	}
	switch declaration.Command {
	case localSizeDirective:
		declaration.Name = "LOCAL"
	case localSSizeDirective:
		declaration.Name = "LOCALS"
	}
}

type declarationNameState uint8

const (
	declarationNew declarationNameState = iota
	declarationDuplicate
	declarationAmbiguous
)

func (a *projectAnalyzer) trackDeclaration(name, rawName, command string, at model.Location, valid bool) declarationNameState {
	if a.current == nil || !valid {
		return declarationNew
	}
	if !a.names.VariableKnown() {
		return declarationNew
	}
	previous, exists := a.declared[name]
	if !exists {
		a.declared[name] = at
		a.declaredNames[name] = rawName
		return declarationNew
	}
	if !a.names.DefinitelyEqualVariable(a.declaredNames[name], rawName) {
		return declarationAmbiguous
	}
	if localSizeDeclaration(command) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA185", Message: fmt.Sprintf(
				"duplicate %s (previous value declared at line %d)", command, previous.Line,
			),
		})
		a.declared[name] = at
		a.declaredNames[name] = rawName
		return declarationNew
	}
	a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
		At: at, Code: "ERA130", Message: fmt.Sprintf(
			"duplicate local declaration %q (first declared at line %d)", name, previous.Line,
		),
	})
	return declarationDuplicate
}

func (a *projectAnalyzer) declarationSymbol(statement model.StatementID, declaration model.DeclarationSyntax, dimensions []int, unknown bool, source string, at model.Location) model.VariableSymbol {
	scope := model.VariableLocal
	if a.function == "" || declaration.Has(model.DeclarationGlobal) || declaration.Has(model.DeclarationCharaData) {
		scope = model.VariableGlobal
	}
	symbol := model.VariableSymbol{
		Statement: statement, Name: declaration.Name, Function: a.function, At: at, Scope: scope, Dimensions: dimensions,
		String: declaration.Command == "#DIMS" || declaration.Command == localSSizeDirective, Ref: declaration.Has(model.DeclarationRef),
		Character: declaration.Has(model.DeclarationCharaData), TypeKnown: !a.uncertainLine,
		Constant: declaration.Has(model.DeclarationConst), Private: scope != model.VariableGlobal,
		UnknownArray: unknown, Count: 1,
	}
	if a.uncertainLine {
		symbol.UnknownArray = true
		symbol.TypeKnown = false
	}
	if symbol.Constant && !a.uncertainLine {
		symbol.ConstValue, symbol.ConstKnown = a.declarationConstant(declaration)
	}
	if numericScalarConst(declaration) {
		symbol.Evidence = []model.DeclarationEvidence{{At: at, Source: source}}
	}
	return symbol
}

func numericScalarConst(declaration model.DeclarationSyntax) bool {
	return declaration.Command == "#DIM" && declaration.Has(model.DeclarationConst) &&
		declaration.DimensionCount == 0
}

func (a *projectAnalyzer) recordDuplicateLocalDeclaration(name string, declaration model.DeclarationSyntax, source string, at model.Location) {
	index, exists := a.locals[a.names.Variable(name)]
	if !exists {
		return
	}
	previous := a.result.Variables[index]
	previous.Count++
	a.symbols.InvalidateScopeConstants(previous.Function, previous.At.File)
	if len(previous.Evidence) > 0 || numericScalarConst(declaration) {
		previous.Evidence = append(previous.Evidence, model.DeclarationEvidence{At: at, Source: source})
	}
	a.symbols.SetVariable(index, previous)
}

func (a *projectAnalyzer) recordAmbiguousLocalDeclaration(name string, declaration model.DeclarationSyntax, source string, at model.Location) {
	index, exists := a.locals[a.names.Variable(name)]
	if !exists {
		return
	}
	previous := a.result.Variables[index]
	previous.Count++
	a.symbols.InvalidateScopeConstants(previous.Function, previous.At.File)
	previous.TypeKnown = false
	previous.UnknownArray = true
	if len(previous.Evidence) > 0 || numericScalarConst(declaration) {
		previous.Evidence = append(previous.Evidence, model.DeclarationEvidence{At: at, Source: source})
	}
	a.symbols.SetVariable(index, previous)
	delete(a.locals, a.names.Variable(name))
}

func (a *projectAnalyzer) recordGlobalDeclaration(name string, declaration model.DeclarationSyntax, symbol model.VariableSymbol, dimensions []int, unknown bool, source string, at model.Location) {
	name = a.names.Variable(name)
	if index, exists := a.symbols.GlobalIndex(name); exists {
		global := a.result.Globals[index]
		previousDeclaration, _ := a.symbols.Declaration(name)
		if !a.names.DefinitelyEqualVariable(previousDeclaration.Name, declaration.Name) {
			if a.initial != nil {
				a.initial.RemoveGlobal(name)
			}
			global.Count++
			global.Known = false
			global.Character = global.Character || symbol.Character
			global.Evidence = append(global.Evidence, model.DeclarationEvidence{At: at, Source: source})
			a.symbols.SetGlobal(index, global)
			delete(a.constants, name)
			delete(a.globalConstants, name)
			delete(a.stringConstants, name)
			a.symbols.ClearDeclarationLocation(name)
			return
		}
		first := model.Location{}
		if len(global.Evidence) > 0 {
			first = global.Evidence[0].At
		}
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA130", Message: fmt.Sprintf("duplicate global declaration %q (first declared at line %d)", name, first.Line),
		})
		global.Count++
		if a.initial != nil {
			a.initial.RemoveGlobal(name)
		}
		global.Character = global.Character || symbol.Character
		global.Evidence = append(global.Evidence, model.DeclarationEvidence{At: at, Source: source})
		a.symbols.SetGlobal(index, global)
		delete(a.constants, name)
		delete(a.globalConstants, name)
		delete(a.stringConstants, name)
		a.symbols.RemoveDeclaration(name)
		return
	}
	known := !a.uncertainLine && !declaration.Has(model.DeclarationCharaData) && !declaration.Has(model.DeclarationRef)
	global := model.GlobalSymbol{
		Name: name, Character: symbol.Character, Known: known, SaveData: declaration.Has(model.DeclarationSaveData), Count: 1,
		Dimensions: dimensions, String: symbol.String, Constant: symbol.Constant, UnknownArray: unknown,
		Evidence: []model.DeclarationEvidence{{At: at, Source: source}},
	}
	if known && symbol.Constant {
		global.ConstValue, global.ConstKnown = a.declarationConstant(declaration)
	}
	a.symbols.AddGlobal(global)
	a.syncSymbolResult()
	a.symbols.SetDeclarationAt(name, declaration, at)
	if a.initial != nil {
		a.initial.RecordGlobal(initialGlobalDeclaration(global, declaration, name, at))
	}
	if global.ConstKnown {
		a.constants[name] = global.ConstValue
		a.globalConstants[name] = global.ConstValue
	}
	if value, known := a.declarationStringConstant(declaration); known {
		a.stringConstants[name] = value
	}
}

func (a *projectAnalyzer) mergeLocalDeclaration(name string, declaration model.DeclarationSyntax, symbol model.VariableSymbol, source string, statusIndex int, valid bool) bool {
	name = a.names.Variable(name)
	index, exists := a.locals[name]
	if !exists {
		return false
	}
	previous := a.result.Variables[index]
	if previous.Scope == model.VariableParameter {
		if !valid {
			return true
		}
		previous.Statement, previous.At, previous.Dimensions = symbol.Statement, symbol.At, symbol.Dimensions
		previous.String, previous.Character, previous.TypeKnown, previous.Ref = symbol.String, symbol.Character, symbol.TypeKnown, symbol.Ref
		previous.Constant, previous.Private = symbol.Constant, true
		previous.UnknownArray = symbol.UnknownArray
		previous.ConstValue, previous.ConstKnown = symbol.ConstValue, symbol.ConstKnown
		previous.Count, previous.Evidence = symbol.Count, symbol.Evidence
		a.updateParameter(name, symbol)
		a.symbols.SetVariable(index, previous)
		a.result.Declarations[statusIndex].Variable = int32(index)
		return true
	}
	if localSizeDeclaration(declaration.Command) {
		previous.Statement, previous.At = symbol.Statement, symbol.At
		previous.Dimensions, previous.String = symbol.Dimensions, symbol.String
		previous.UnknownArray, previous.Count = symbol.UnknownArray, previous.Count+1
		appendLocalDeclarationEvidence(&previous, declaration, source, symbol.At)
		a.symbols.SetVariable(index, previous)
		a.result.Declarations[statusIndex].Variable = int32(index)
		return true
	}
	previous.Count++
	appendLocalDeclarationEvidence(&previous, declaration, source, symbol.At)
	a.symbols.SetVariable(index, previous)
	return true
}

func appendLocalDeclarationEvidence(previous *model.VariableSymbol, declaration model.DeclarationSyntax, source string, at model.Location) {
	if len(previous.Evidence) > 0 || numericScalarConst(declaration) {
		previous.Evidence = append(previous.Evidence, model.DeclarationEvidence{At: at, Source: source})
	}
}

func (a *projectAnalyzer) publishVariable(name string, symbol model.VariableSymbol, statusIndex int) {
	name = a.names.Variable(name)
	a.symbols.AddVariable(symbol)
	a.symbols.InvalidateScopeConstants(symbol.Function, symbol.At.File)
	a.syncSymbolResult()
	index := len(a.result.Variables) - 1
	a.result.Declarations[statusIndex].Variable = int32(index)
	if a.function != "" {
		a.locals[name] = len(a.result.Variables) - 1
		delete(a.constants, name)
		if symbol.ConstKnown {
			a.constants[name] = symbol.ConstValue
		}
	}
}
