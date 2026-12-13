package analysis

import "github.com/prepaser/eracheck/internal/semantic/internal/initial"

func (a *projectAnalyzer) resolveInitialValues() {
	if a.initial == nil {
		return
	}
	refinement := a.initial.Resolve()
	a.applyInitialRefinement(refinement)
	a.refreshGlobalDeclarations()
}

func (a *projectAnalyzer) applyInitialRefinement(refinement initial.Refinement) {
	for _, update := range refinement.Globals {
		index, ok := a.symbols.GlobalIndex(update.Name)
		if !ok || index < 0 || index >= len(a.result.Globals) {
			continue
		}
		if update.ConstKnown && update.ConstExact && a.result.Globals[index].Constant {
			a.globalConstants[update.Name] = update.ConstValue
			a.constants[update.Name] = update.ConstValue
		}
	}
	for _, update := range refinement.Locals {
		_ = update
	}
}
