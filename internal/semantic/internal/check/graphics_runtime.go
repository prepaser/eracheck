package check

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) legacyWinAPIGraphicsGuard(name string) bool {
	spec, ok := a.builtinSpec(name)
	return ok && spec.Kind&contracts.BuiltinMethod != 0 && model.LegacyWinAPIGraphicsGuard(a.loader.Runtime, name)
}
