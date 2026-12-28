package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

const (
	functionStringDirective = "#FUNCTIONS"
	localSizeDirective      = "#LOCALSIZE"
	localSSizeDirective     = "#LOCALSSIZE"
)

func newProjectAnalyzer(project model.Project, config model.Config) *projectAnalyzer {
	loader := project.LoaderFacts()
	names := symbols.NewPolicy(loader.Runtime)
	verifiedLazy := symbols.ValidatedLazyProviders(project, names)
	sourcesComplete := project.SourcesComplete() && !project.SourceSetAmbiguous()
	functionNamesUnknown := false
	for _, source := range project.SourceView() {
		if source.DecodingAmbiguous {
			sourcesComplete = false
			functionNamesUnknown = true
		}
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 || !symbols.UncertainFunctionName(line, source.StatementAt(line.Statement)) {
				continue
			}
			possible := source.DecodingFunctionNames[line.Line]
			finite := len(possible) != 0 && !source.DecodingAmbiguous && !source.SourceSetAmbiguous && !source.LoaderEffectsOpaque
			for _, name := range possible {
				if !names.FunctionDefinitionKnown(name) {
					finite = false
					break
				}
			}
			if !finite {
				sourcesComplete = false
				functionNamesUnknown = true
			}
		}
	}
	config.Builtins = symbols.NormalizeBuiltinNames(config.Builtins, names.Function)
	ambiguousFunctions := symbols.FinalFunctionAmbiguity(project, names, verifiedLazy)
	expressionMethods, functionReturnTypes := functionMethods(project, names, verifiedLazy, ambiguousFunctions)
	analyzer := &projectAnalyzer{
		config:                  config,
		loader:                  loader,
		verifiedLazy:            verifiedLazy,
		names:                   names,
		globalConstants:         map[string]int{},
		onlyEvents:              map[string]model.Location{},
		functionNames:           symbols.DeclaredFunctionNames(project, names),
		expressionMethods:       expressionMethods,
		functionReturnTypes:     functionReturnTypes,
		conditionalBranchFacts:  map[conditionalFactKey]struct{}{},
		uncertainLocations:      map[model.Location]bool{},
		runtimeConfigCandidates: map[runtimeConfigCandidateKey]bool{},
		metadataIgnoredSites:    map[semanticExpressionSite]bool{},
		predeclaredLocals:       predeclaredLocalTypes(project, names),
		expressions:             model.NewExprStore(),
		functionContext:         functionContext{constants: map[string]int{}},
		sourcesComplete:         sourcesComplete,
		functionNamesUnknown:    functionNamesUnknown,
		sourceContentsComplete:  project.SourcesComplete(),
		uncertainLoaderOpaque:   !project.SourcesComplete(),
	}
	if project.SourceSetAmbiguous() {
		analyzer.uncertainLoaderOpaque = analyzer.uncertainLoaderOpaque || len(project.MacroView()) != 0
		for _, source := range project.SourceView() {
			if sourceHasDefine(source.Text) || source.SourceSetAmbiguous && (source.LoaderEffectsOpaque || source.DecodingAmbiguous || strings.Contains(source.Text, "[[")) {
				analyzer.uncertainLoaderOpaque = true
				break
			}
		}
	}
	analyzer.symbols = symbols.New(names)
	analyzer.symbols.IndexPaths(project.SourceView())
	for _, source := range project.SourceView() {
		for _, possible := range source.DecodingFunctionNames {
			for _, name := range possible {
				analyzer.symbols.MarkAmbiguous(name)
			}
		}
	}
	for name := range ambiguousFunctions {
		analyzer.symbols.MarkAmbiguous(name)
	}
	analyzer.initial = initial.NewState(initialHost{analyzer: analyzer})
	analyzer.initial.SetLoaderIgnoreTripleSymbol(loader.Runtime.SystemIgnoreTripleSymbol)
	analyzer.initial.SetGraphicsDrawingMode(loader.Runtime.TextDrawingMode)
	return analyzer
}

func (a *projectAnalyzer) expressionScratch() *model.ExprStore {
	if a.scratch == nil {
		store := model.NewExprStore()
		a.scratch = &store
	}
	return a.scratch
}

type projectAnalyzer struct {
	signatures                 map[int]model.FunctionSignature
	scratch                    *model.ExprStore
	deferGlobals               bool
	globalQueue                []globalDeclarationAttempt
	userTableBinder            *userTableBinder
	config                     model.Config
	loader                     model.LoaderFacts
	verifiedLazy               map[string]model.Location
	result                     model.SemanticResult
	globalConstants            map[string]int
	localDeclarations          []semanticLocalDeclaration
	jumpBodies                 []model.StatementID
	formBodies                 []model.StatementID
	onlyEvents                 map[string]model.Location
	functionNames              map[string]struct{}
	expressionMethods          map[string]bool
	functionReturnTypes        map[string]bool
	functionsFinalized         bool
	pendingMetadataTargets     []pendingMetadataTarget
	uncertainLoaderHeaders     []model.FunctionSymbol
	uncertainLoaderGlobals     []string
	uncertainLoaderLocals      []uncertainLoaderLocal
	uncertainLoaderOpaque      bool
	conditionalBranchFacts     map[conditionalFactKey]struct{}
	conditionalBranchActive    bool
	conditionalScopeSeen       bool
	conditionalBranchOwner     string
	uncertainLocations         map[model.Location]bool
	runtimeConfigCandidates    map[runtimeConfigCandidateKey]bool
	metadataIgnoredSites       map[semanticExpressionSite]bool
	invalidIndexShapes         map[model.Location]bool
	loadConstructionCandidates map[model.Location][]model.DiagnosticCandidate
	parseCallCandidates        map[model.StatementID][]expressionParseCandidate
	declarationOutcomes        map[model.Location]check.DeclarationOutcome
	privateLoaderEffects       map[string][]string
	privateReplayUncertain     map[string]bool
	privatePotentialEffects    map[string][]string
	privateReads               map[string]map[string]bool
	privateReadUnknown         map[string]bool
	privateEffectOrigins       map[string]privateEffectOrigin
	privateOpaqueOrigin        privateEffectOrigin
	privateResourceOrigin      privateEffectOrigin
	privateCurrentFile         string
	privateCheckedTargets      map[string]bool
	loadingExpressionSites     map[semanticExpressionSite]bool
	resolvingLoadingExpr       bool
	predeclaredLocals          map[string]map[string]localTypeBinding
	scopeUnknown               bool
	expressions                model.ExprStore
	validationPhase            contracts.ValidationPhase
	names                      symbols.Policy
	sourcesComplete            bool
	functionNamesUnknown       bool
	sourceContentsComplete     bool
	uncertainLine              bool
	initial                    *initial.State
	symbols                    *symbols.Index
	checks                     checkerSet
	functionContext
}

type semanticLocalDeclaration struct {
	owner       string
	path        string
	name        string
	declaration model.DeclarationSyntax
	at          model.Location
	unknown     bool
}

type localTypeBinding struct {
	string, known, constant bool
}

func predeclaredLocalTypes(project model.Project, names symbols.Policy) map[string]map[string]localTypeBinding {
	out := map[string]map[string]localTypeBinding{}
	add := func(owner, name string, stringType, known, constant bool) {
		if owner == "" || name == "" {
			return
		}
		if out[owner] == nil {
			out[owner] = map[string]localTypeBinding{}
		}
		if old, exists := out[owner][name]; exists {
			if !old.known || !known || old.string != stringType || old.constant != constant {
				out[owner][name] = localTypeBinding{}
			}
			return
		}
		out[owner][name] = localTypeBinding{string: stringType, known: known, constant: constant && known}
	}
	for _, source := range project.SourceView() {
		owner := ""
		for _, line := range source.Lines {
			if line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			if statement.Kind == model.StatementFunction {
				owner = names.FunctionDefinitionOrFunction(statement.Name)
				record, ok := source.IR.Statement(line.Statement)
				if !ok {
					continue
				}
				detail, ok := source.IR.StatementDetail(record.Detail)
				if !ok {
					continue
				}
				header, ok := source.IR.FunctionHeader(detail.Function)
				if !ok {
					continue
				}
				for _, parameter := range header.Parameters {
					add(owner, names.Variable(parameter.Name), parameter.String, parameter.TypeKnown && !line.Ambiguous, parameter.Constant)
				}
				continue
			}
			if owner == "" {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok {
				continue
			}
			declaration, ok := readDeclaration(source.IR, record)
			if !ok || declaration.Name == "" || declaration.Has(model.DeclarationGlobal) || declaration.Has(model.DeclarationCharaData) {
				continue
			}
			stringType := declaration.Command == "#DIMS" || declaration.Command == localSSizeDirective
			known := !declaration.Ambiguous && !line.Ambiguous && line.ConditionalDepth == 0 && record.Flags&model.StatementUncertainOperands == 0
			add(owner, names.Variable(declaration.Name), stringType, known, declaration.Has(model.DeclarationConst))
		}
	}
	return out
}

type semanticScopeKey struct {
	owner string
	path  string
}

type conditionalFactKey struct {
	owner  string
	name   string
	global bool
}
