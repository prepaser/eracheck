package contracts

import "strings"

func ReservedMacroNames(engine string) map[string]bool {
	names := make(map[string]bool, len(builtinSpecs)+len(systemVariableSpecs))
	for _, name := range strings.Fields("IS TO INT STR REFFUNC STATIC DYNAMIC GLOBAL PRIVATE SAVEDATA CHARADATA REF __DEBUG__ __SKIP__ _") {
		names[name] = true
	}
	for _, spec := range builtinSpecs {
		method := spec.EmueraEM && spec.Emuera1824
		command := spec.CommandEmueraEM && spec.CommandEmuera1824
		if strings.EqualFold(engine, "emuera-em") {
			method = spec.EmueraEM
			command = spec.CommandEmueraEM
		} else if strings.EqualFold(engine, "emuera-1824") {
			method = spec.Emuera1824
			command = spec.CommandEmuera1824
		}
		if method || command {
			names[spec.Name] = true
		}
	}
	for _, spec := range systemVariableSpecs {
		available := spec.EmueraEM && spec.Emuera1824
		if strings.EqualFold(engine, "emuera-em") {
			available = spec.EmueraEM
		} else if strings.EqualFold(engine, "emuera-1824") {
			available = spec.Emuera1824
		}
		if available {
			names[spec.Name] = true
		}
	}
	return names
}
