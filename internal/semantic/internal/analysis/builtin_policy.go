package analysis

import "github.com/prepaser/eracheck/internal/contracts"

func (a *projectAnalyzer) allowOmittedArguments() bool {
	return a.loader.AllowOmittedArguments || a.loader.Runtime.Loaded && !a.loader.Runtime.AllowOmittedArguments.Known()
}
func (a *projectAnalyzer) autoConvertArguments() bool {
	return a.loader.AutoConvertArguments || a.loader.Runtime.Loaded && !a.loader.Runtime.AutoConvertArguments.Known()
}
func (a *projectAnalyzer) customBuiltin(name string) bool {
	return a.config.Builtins[a.names.Function(name)]
}
func availableCallableBuiltin(name, engine string) bool {
	spec, ok := contracts.BuiltinView(name)
	return ok && spec.Name == name && contracts.CallableBuiltinAvailable(name, engine)
}
