package ir

import (
	model "github.com/prepaser/eracheck/internal/model"

	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func RefIndexForFunction(f Function) int {
	for index, ref := range f.ParamRefs {
		if ref {
			return index
		}
	}
	return -1
}

func FormalSlotIndexID(arena *Arena, id model.ExprID, parameters []string) (int, bool) {
	if arena == nil || !arena.Contains(id) {
		return -1, false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprName {
		policy := arena.ArenaPolicy()
		name := StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		for index, parameter := range parameters {
			parameter = StateName(policy, pkpolicy.NameVariables, parameter)
			if name == parameter || strings.HasSuffix(parameter, ":0") && name == strings.TrimSuffix(parameter, ":0") {
				return index, true
			}
		}
		return -1, false
	}
	if node.Kind != model.ExprArray || node.Count != 1 {
		return -1, false
	}
	index := arena.NodeAt(arena.ArgumentAt(int(node.Left)))
	if index.Kind != model.ExprInteger || index.Integer() < 0 {
		return -1, false
	}
	policy := arena.ArenaPolicy()
	target := StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())) + ":" + strconv.Itoa(index.Integer())
	for parameterIndex, parameter := range parameters {
		if target == StateName(policy, pkpolicy.NameVariables, parameter) {
			return parameterIndex, true
		}
	}
	return -1, false
}
