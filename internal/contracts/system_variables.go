package contracts

import (
	"iter"
	"slices"
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/model"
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

func (spec SystemVariableSpec) Available(engine string) bool {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "emuera-em":
		return spec.EmueraEM
	case "emuera-1824":
		return spec.Emuera1824
	default:
		return spec.EmueraEM && spec.Emuera1824
	}
}

// SystemVariableSpecFor includes reserved names whose runtime behavior is not modeled.
func SystemVariableSpecFor(name string) (SystemVariableSpec, bool) {
	spec, ok := systemVariableSpecs[name]
	return spec, ok
}

func SystemVariableDeclaration(name string) (model.ValueDeclaration, VariableStorage, bool) {
	spec, ok := SystemVariable(name)
	if !ok {
		return model.ValueDeclaration{}, 0, false
	}
	return model.ValueDeclaration{
		Dimensions: make([]int, int(spec.Rank)),
		String:     spec.Value == VariableString,
		Character:  spec.Storage == VariableCharacter,
		Constant:   spec.Constant,
	}, spec.Storage, true
}

func SystemVariableSpecs() []SystemVariableSpec {
	return slices.Clone(cachedSystemVariableSpecs())
}

// SystemVariables iterates over the generated system-variable ordering.
func SystemVariables() iter.Seq[SystemVariableSpec] {
	return slices.Values(cachedSystemVariableSpecs())
}

func cachedSystemVariableSpecs() []SystemVariableSpec {
	systemVariableSpecsOnce.Do(func() {
		systemVariableSpecsSorted = make([]SystemVariableSpec, 0, len(systemVariableSpecs))
		for _, spec := range systemVariableSpecs {
			systemVariableSpecsSorted = append(systemVariableSpecsSorted, spec)
		}
		slices.SortFunc(systemVariableSpecsSorted, func(left, right SystemVariableSpec) int {
			return strings.Compare(left.Name, right.Name)
		})
	})
	return systemVariableSpecsSorted
}

var (
	systemVariableSpecsOnce   sync.Once
	systemVariableSpecsSorted []SystemVariableSpec
)
