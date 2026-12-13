package contracts

import (
	"slices"
	"strings"
)

type VariableValue uint8

const (
	VariableInteger VariableValue = iota + 1
	VariableString
)

type VariableStorage uint8

const (
	VariableGlobal VariableStorage = iota + 1
	VariableCharacter
	VariableLocal
	VariableEngine
)

type SystemVariableSpec struct {
	Name       string
	Value      VariableValue
	Storage    VariableStorage
	Rank       uint8
	Writable   bool
	Constant   bool
	EmueraEM   bool
	Emuera1824 bool
	Modeled    bool
}

func SystemVariable(name string) (SystemVariableSpec, bool) {
	spec, ok := systemVariableSpecs[name]
	return spec, ok && spec.Modeled
}

func ResultsArraySize(bounds map[string][]int, forbidden, unknown map[string]bool) (int, bool) {
	if bounds == nil || forbidden["RESULTS"] || unknown["RESULTS"] {
		return 0, false
	}
	if dimensions, known := bounds["RESULTS"]; known {
		if len(dimensions) != 1 || dimensions[0] <= 0 {
			return 0, false
		}
		return dimensions[0], true
	}
	return 100, true
}

func SystemVariableSpecs() []SystemVariableSpec {
	out := make([]SystemVariableSpec, 0, len(systemVariableSpecs))
	for _, spec := range systemVariableSpecs {
		out = append(out, spec)
	}
	slices.SortFunc(out, func(left, right SystemVariableSpec) int {
		return strings.Compare(left.Name, right.Name)
	})
	return out
}
