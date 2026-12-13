package engine

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type TerminalArray struct{ terminalRefStorage }

func BindTerminalArray(authority *graph.CFGAuthority, owner string, ref syntax.Ref) (TerminalArray, bool) {
	function, ok := CurrentSourceFunction(authority, owner)
	if !ok || ref.Kind() != syntax.Array {
		return TerminalArray{}, false
	}
	name, ok := function.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
	if !ok {
		return TerminalArray{}, false
	}
	declarations, ok := summaryFunctionSourceDeclarations(function)
	if !ok {
		return TerminalArray{}, false
	}
	var storage terminalRefStorage
	for _, d := range declarations {
		if summaryDeclarationName(d.Source, function.NamePolicy) != name {
			continue
		}
		if storage.base != "" {
			return TerminalArray{}, false
		}
		storage, ok = terminalRefStorageFor(function, d.Source, false)
		if !ok {
			return TerminalArray{}, false
		}
	}
	if storage.base == "" {
		storage, ok = terminalRefGlobal(function, name)
	}
	return TerminalArray{storage}, ok && !storage.scalar && storage.base == name && int(ref.Node().Count) == len(storage.sizes)
}

func (a TerminalArray) Kind() ValueKind { return a.kind }

func (s terminalRefStorage) Element(indices []int) (string, bool) {
	if len(indices) != len(s.sizes) {
		return "", false
	}
	for i, index := range indices {
		if index < 0 || index >= s.sizes[i] {
			return "", false
		}
	}
	if s.scalar {
		return s.base, true
	}
	var key strings.Builder
	key.WriteString("$ARRAY:")
	key.WriteString(s.base)
	for _, index := range indices {
		key.WriteByte(':')
		key.WriteString(strconv.Itoa(index))
	}
	return key.String(), true
}
