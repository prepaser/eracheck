package analysis

import "github.com/prepaser/eracheck/internal/semantic/internal/symbols"

// syncSymbolResult rebinds the public stage result to the symbol index's
// storage. The index is the mutable owner; SemanticResult only exposes its
// final borrowed slices.
func (a *projectAnalyzer) syncSymbolResult() {
	if a.symbols == nil {
		a.symbols = symbols.New(a.names)
	}
	a.result.Functions = a.symbols.Functions()
	a.result.Variables = a.symbols.Variables()
	a.result.Globals = a.symbols.Globals()
	a.result.Labels = a.symbols.Labels()
}
