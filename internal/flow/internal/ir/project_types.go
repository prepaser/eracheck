package ir

import (
	"github.com/prepaser/eracheck/internal/contracts"
)

var (
	Builtins = func() map[string]bool {
		out := make(map[string]bool)
		for _, name := range contracts.CallableBuiltins() {
			out[name] = true
		}
		return out
	}()
)
var (
	ReadonlyBuiltinVariables = func() map[string]bool {
		out := make(map[string]bool)
		for _, name := range contracts.ReadonlyBuiltinVariables() {
			out[name] = true
		}
		return out
	}()
)
