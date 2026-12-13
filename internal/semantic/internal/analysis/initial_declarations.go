package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

func (a *projectAnalyzer) refreshGlobalDeclarations() {
	if a.initial != nil {
		for _, candidate := range a.initial.GlobalConstantCycleDiagnostics() {
			if !a.hasCandidate(candidate) {
				a.result.Candidates = append(a.result.Candidates, candidate)
			}
		}
	}
	declarations := a.symbols.Declarations()
	if len(declarations) == 0 {
		return
	}
	dimensionConstants := a.initialCompiletimeConstants(a.globalConstants)
	stringConstants := a.globalStringConstantsMap()
	for name, declaration := range declarations {
		index, ok := a.symbols.GlobalIndex(name)
		if !ok || index < 0 || index >= len(a.result.Globals) {
			continue
		}
		global := a.result.Globals[index]
		if global.Count != 1 {
			continue
		}
		if a.initial != nil {
			value, known, exact, _ := a.initial.InitialValue("", name)
			if global.Constant && known && exact {
				global.ConstValue, global.ConstKnown = value, true
				a.globalConstants[name] = value
				a.constants[name] = value
				dimensionConstants[name] = value
			}
		}
		scoped := *a
		scoped.function, scoped.locals, scoped.constants, scoped.stringConstants = "", nil, dimensionConstants, stringConstants
		wasUnknown := global.UnknownArray
		dimensions, unknown := scoped.declarationDimensions(declaration)
		if len(dimensions) != 0 {
			global.Dimensions, global.UnknownArray = dimensions, unknown
		}
		a.symbols.SetGlobal(index, global)
		if wasUnknown {
			at, _ := a.symbols.DeclarationAt(name)
			issues, _ := check.CheckDeclaration(at, declaration, false, semanticDeclarationEvaluator{
				constants: scoped.constants, names: a.names, resolve: a.resolveLoaderIntegerCall,
				engine: a.config.Engine, callType: scoped.declarationCallValueType,
				stringType: scoped.declarationExpressionStringType, definite: true, analyzer: &scoped,
			})
			for _, issue := range issues {
				if !a.hasCandidate(issue) {
					a.result.Candidates = append(a.result.Candidates, issue)
				}
			}
		}
		if declaration.HasInitializer {
			at, _ := a.symbols.DeclarationAt(name)
			declaration.EachInitializer(func(source string) bool {
				if scoped.initializerKnownNonconstant(source) && !a.hasInitializerDiagnostic(at) {
					a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA170", Message: declaration.Command + " initializer must be a compile-time term"})
				}
				if stringValue, known := scoped.declarationExpressionStringType(source); known && stringValue != (declaration.Command == "#DIMS") {
					candidate := model.DiagnosticCandidate{At: at, Code: "ERA170", Message: declaration.Command + " initializer value has the wrong type"}
					if !a.hasCandidate(candidate) {
						a.result.Candidates = append(a.result.Candidates, candidate)
					}
				}
				return true
			})
		}
	}
}

func (a *projectAnalyzer) hasInitializerDiagnostic(at model.Location) bool {
	for _, candidate := range a.result.Candidates {
		if candidate.At == at && candidate.Code == "ERA170" && strings.Contains(candidate.Message, "initializer must be a compile-time term") {
			return true
		}
	}
	return false
}

func (a *projectAnalyzer) refreshLocalDeclarations() {
	if a.initial != nil {
		for _, candidate := range a.initial.LocalConstantCycleDiagnostics() {
			if !a.hasCandidate(candidate) {
				a.result.Candidates = append(a.result.Candidates, candidate)
			}
		}
	}
	constantsByScope := make(map[semanticScopeKey]map[string]int)
	for _, record := range a.localDeclarations {
		key := semanticScopeKey{owner: record.owner, path: record.path}
		locals := a.symbols.ScopeIndices(key.owner, key.path)
		if locals == nil {
			continue
		}
		constants, exists := constantsByScope[key]
		if !exists {
			constants = a.globalConstants
			copied := false
			for name, index := range locals {
				if index < 0 || index >= len(a.result.Variables) {
					continue
				}
				variable := a.result.Variables[index]
				if variable.Constant && variable.ConstKnown {
					if value, known := constants[name]; known && value == variable.ConstValue {
						continue
					}
					if !copied {
						constants = cloneIntegerMap(a.globalConstants)
						copied = true
					}
					constants[name] = variable.ConstValue
				}
			}
			constantsByScope[key] = constants
		}
		scoped := *a
		scoped.function, scoped.locals, scoped.constants = record.owner, locals, constants
		if index, ok := locals[record.name]; ok && index >= 0 && index < len(a.result.Variables) {
			dimensions, unknown := scoped.declarationDimensions(record.declaration)
			if record.unknown && len(dimensions) != 0 {
				variable := a.result.Variables[index]
				variable.Dimensions, variable.UnknownArray = dimensions, unknown
				a.symbols.SetVariable(index, variable)
			}
			scoped.recordLocalInitialDeclaration(record.name, record.declaration, a.result.Variables[index], dimensions, unknown, record.at)
		}
		needsCheck := record.unknown || record.declaration.HasInitializer
		if !needsCheck {
			continue
		}
		issues, _ := check.CheckDeclaration(record.at, record.declaration, true, semanticDeclarationEvaluator{
			constants: constants, names: a.names, resolve: a.resolveLoaderIntegerCall,
			engine: a.config.Engine, callType: scoped.declarationCallValueType,
			stringType: scoped.declarationExpressionStringType, definite: true, analyzer: &scoped,
		})
		for _, issue := range issues {
			if !a.hasCandidate(issue) {
				a.result.Candidates = append(a.result.Candidates, issue)
			}
		}
	}
}

func (a *projectAnalyzer) hasCandidate(want model.DiagnosticCandidate) bool {
	for _, candidate := range a.result.Candidates {
		if candidate.At == want.At && candidate.Code == want.Code && candidate.Message == want.Message {
			return true
		}
	}
	return false
}
