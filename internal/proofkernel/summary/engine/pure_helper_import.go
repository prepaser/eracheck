package engine

import gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

func importedPureHelpers(functions []SummaryFunction) map[string]gate.PureFunctionToken {
	imported := map[string]gate.PureFunctionToken{}
	conflicts := map[string]bool{}
	for _, function := range functions {
		for _, raw := range function.PureHelpers {
			token, ok := clonePureHelperToken(raw)
			if !ok {
				continue
			}
			name, known := token.ReferenceName(function.NamePolicy)
			if !known || conflicts[name] {
				continue
			}
			if previous, exists := imported[name]; exists && !samePureHelperToken(previous, token) {
				delete(imported, name)
				conflicts[name] = true
				continue
			}
			imported[name] = token
		}
	}
	return imported
}

func clonePureHelperToken(token gate.PureFunctionToken) (gate.PureFunctionToken, bool) {
	return token.CloneForImport()
}

func samePureHelperToken(left, right gate.PureFunctionToken) bool {
	return left.Same(right)
}
