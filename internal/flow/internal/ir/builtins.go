package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
)

func NameSet(names string) map[string]bool {
	result := make(map[string]bool)
	for _, name := range strings.Fields(names) {
		result[name] = true
	}
	return result
}

func IsBuiltinMethod(name string) bool {
	spec, ok := LookupBuiltinSpec(name)
	return ok && spec.Kind&contracts.BuiltinMethod != 0
}

func CommandArgumentPolicy(name string) contracts.BuiltinArgumentPolicy {
	if spec, ok := LookupBuiltinSpec(name); ok && spec.Kind&contracts.BuiltinCommand != 0 {
		return spec.CommandArguments
	}
	return contracts.BuiltinArgumentsDefault
}

func LookupBuiltinSpec(name string) (contracts.BuiltinSpec, bool) {
	return contracts.BuiltinView(Key(name))
}

func BuiltinSemanticsAvailable(spec contracts.BuiltinSpec, engine string) bool {
	return BuiltinSemanticsAvailableForKind(spec, engine, spec.Kind)
}

func BuiltinSemanticsAvailableForKind(spec contracts.BuiltinSpec, engine string, kind contracts.BuiltinKind) bool {
	if kind&contracts.BuiltinMethod != 0 && spec.Kind&contracts.BuiltinMethod != 0 && contracts.BuiltinMethodSemanticsAvailable(spec, engine) {
		return true
	}
	return kind&contracts.BuiltinCommand != 0 && contracts.BuiltinCommandSemanticsAvailable(spec, engine)
}

func BuiltinAvailableForKind(spec contracts.BuiltinSpec, engine string, kind contracts.BuiltinKind) bool {
	available := false
	if kind&contracts.BuiltinMethod != 0 && spec.Kind&contracts.BuiltinMethod != 0 {
		available = runtimeAvailability(spec.EmueraEM, spec.Emuera1824, engine)
	}
	if kind&contracts.BuiltinCommand != 0 {
		available = available || contracts.BuiltinCommandAvailable(spec, engine)
	}
	return available
}

func runtimeAvailability(emueraEM, emuera1824 bool, engine string) bool {
	switch Key(engine) {
	case "", "COMMON":
		return emueraEM || emuera1824
	case "EMUERA-EM":
		return emueraEM
	case "EMUERA-1824":
		return emuera1824
	default:
		return false
	}
}
