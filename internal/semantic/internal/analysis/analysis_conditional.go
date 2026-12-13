package analysis

import "github.com/prepaser/eracheck/internal/model"

func (a *projectAnalyzer) finishConditionalBranch() {
	if !a.conditionalBranchActive {
		return
	}
	for fact := range a.conditionalBranchFacts {
		if fact.global || fact.owner == "" {
			a.symbols.MarkConditionalGlobal(fact.name)
			delete(a.constants, fact.name)
			delete(a.globalConstants, fact.name)
			a.invalidateConditionalFact(fact.name, "", true)
			continue
		}
		a.symbols.MarkConditionalLocal(fact.owner, fact.name)
		a.invalidateConditionalFact(fact.name, fact.owner, false)
	}
	if a.conditionalScopeSeen {
		a.scopeUnknown = true
	}
	a.conditionalBranchActive = false
	a.conditionalBranchFacts = map[conditionalFactKey]struct{}{}
	a.conditionalScopeSeen = false
	a.conditionalBranchOwner = ""
}

func (a *projectAnalyzer) markConditionalName(name string, global bool) {
	if !a.conditionalBranchActive {
		if !a.uncertainLine {
			return
		}
		name = a.names.Variable(name)
		if name == "" {
			return
		}
		if global || a.function == "" {
			a.symbols.MarkConditionalGlobal(name)
			delete(a.constants, name)
			delete(a.globalConstants, name)
			a.invalidateConditionalFact(name, "", true)
			return
		}
		owner := a.names.Function(a.function)
		a.symbols.MarkConditionalLocal(owner, name)
		a.invalidateConditionalFact(name, owner, false)
		return
	}
	name = a.names.Variable(name)
	if name != "" {
		owner := a.conditionalBranchOwner
		if owner == "" && !global {
			owner = a.names.Function(a.function)
		}
		isGlobal := global || owner == ""
		if isGlobal {
			owner = ""
		}
		a.conditionalBranchFacts[conditionalFactKey{owner: owner, name: name, global: isGlobal}] = struct{}{}
	}
}

func (a *projectAnalyzer) markConditionalDeclaration(declaration model.DeclarationSyntax) {
	defaultDeclarationName(&declaration)
	a.markConditionalName(declaration.Name, declaration.Has(model.DeclarationGlobal) || declaration.Has(model.DeclarationCharaData))
}

func (a *projectAnalyzer) clearConditionalName(name string, global bool) {
	name = a.names.Variable(name)
	if name == "" {
		return
	}
	if global || a.function == "" {
		a.symbols.ClearConditionalGlobal(name)
		return
	}
	owner := a.names.Function(a.function)
	a.symbols.ClearConditionalLocal(owner, name)
}

func (a *projectAnalyzer) invalidateConditionalFact(name, owner string, global bool) {
	if a.initial != nil {
		a.initial.Invalidate(owner, name, global)
	}
	if global {
		if index, ok := a.symbols.GlobalIndex(name); ok && index >= 0 && index < len(a.result.Globals) {
			global := a.result.Globals[index]
			global.Known = false
			global.Constant, global.ConstKnown = false, false
			global.UnknownArray = true
			a.symbols.SetGlobal(index, global)
		}
		return
	}
	for index := range a.result.Variables {
		variable := a.result.Variables[index]
		if a.names.Function(variable.Function) != owner || a.names.Variable(variable.Name) != name {
			continue
		}
		variable.Dimensions = nil
		variable.String, variable.Character, variable.TypeKnown = false, false, false
		variable.Ref, variable.Constant, variable.ConstKnown = false, false, false
		variable.UnknownArray = true
		a.symbols.SetVariable(index, variable)
	}
	if owner != a.names.Function(a.function) || a.current == nil {
		return
	}
	for index := range a.current.Header.Parameters {
		parameter := &a.current.Header.Parameters[index]
		if a.names.Variable(parameter.Name) != name {
			continue
		}
		parameter.Dimensions = nil
		parameter.String, parameter.TypeKnown = false, false
		parameter.Ref, parameter.Constant = false, false
		parameter.BindingUnknown = true
		parameter.Optional, parameter.DefaultString, parameter.DefaultTypeKnown = false, false, false
	}
}

func (a *projectAnalyzer) markConditionalScope() {
	if a.current != nil {
		a.current.Ambiguous = true
	}
	if a.conditionalBranchActive {
		a.conditionalScopeSeen = true
	}
}
