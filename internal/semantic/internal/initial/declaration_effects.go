package initial

import "strings"

func (e *Engine) invalidateGlobalDeclarationMutations() {
	targets := map[string]bool{}
	all := false
	for _, declaration := range e.globalDeclarations {
		collect := func(source string) bool {
			reader, id, parsed := e.cachedExpression(source)
			if !parsed {
				all = all || strings.Contains(source, `@"`)
				return !all
			}
			nested, unknown := e.loaderMutationTargets("", reader, id)
			for name := range nested {
				targets[name] = true
			}
			all = all || unknown
			return !all
		}
		declaration.Declaration.EachDimension(collect)
		declaration.Declaration.EachInitializer(collect)
		if all {
			break
		}
	}
	if !all && len(targets) == 0 {
		return
	}
	constants := e.MetadataConstants("", nil, nil)
	if all {
		e.invalidateAllLoaderMutations("", constants)
		return
	}
	// Declaration refinement is a dependency solve, not a native execution order.
	for name := range targets {
		e.invalidateGlobalLoaderMutation(name, constants)
	}
}
