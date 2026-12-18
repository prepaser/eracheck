package state

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func SetAbstractWriteFact(out Editor, name string, value flowvalue.Value) {
	if !value.Tracked() {
		DeleteAbstractWriteFact(out, name)
		return
	}
	location := storage.ParseFact(name)
	if !location.Array {
		syncAbstractZeroAlias(out, name, value)
	} else if location.IsZeroElement() {
		syncAbstractScalarAlias(out, location.Base, value)
	} else if location.AllZeroIndexes() {
		invalidateAbstractZeroAliases(out, location.Base)
		out.DeleteFact(NewFactKey(location.Base))
	}
	out.SetFact(NewFactKey(name), value)
}

func DeleteAbstractWriteFact(out Editor, name string) {
	location := storage.ParseFact(name)
	out.DeleteFact(NewFactKey(name))
	if !location.Array {
		invalidateAbstractZeroAliases(out, name)
	} else if location.AllZeroIndexes() {
		invalidateAbstractZeroAliases(out, location.Base)
		out.DeleteFact(NewFactKey(location.Base))
	}
}

func LookupAbstractWriteFact(reader Reader, name string) (flowvalue.Value, bool) {
	if value, found := reader.LookupFact(NewFactKey(name)); found {
		return value, true
	}
	_, value, found := lookupWriteAlias(reader, name)
	return value, found
}

// A synchronized copy carries the dependencies of the original write.
func LookupWriteOrigin(reader Reader, name string) (FactKey, flowvalue.Value, bool) {
	key := NewFactKey(name)
	value, found := reader.LookupFact(key)
	if !found {
		return lookupWriteAlias(reader, name)
	}
	if value.Dependencies != "" && value.Dependencies != name {
		alias, original, ok := lookupWriteAlias(reader, name)
		if ok && original.Dependencies != value.Dependencies && value == syncedAliasValue(name, original) {
			return alias, original, true
		}
	}
	return key, value, true
}

func lookupWriteAlias(reader Reader, name string) (FactKey, flowvalue.Value, bool) {
	base := name
	array := strings.HasPrefix(name, flowvalue.AbstractArrayPrefix)
	if array {
		location := storage.ParseFact(name)
		if !location.IsZeroElement() {
			return FactKey{}, flowvalue.Value{}, false
		}
		base = location.Base
	} else if strings.HasPrefix(name, "$") {
		return FactKey{}, flowvalue.Value{}, false
	}
	if _, declared := DeclaredCharacterArrayRank(reader, base); declared {
		return FactKey{}, flowvalue.Value{}, false
	}
	if characterVariable(reader, base) {
		return FactKey{}, flowvalue.Value{}, false
	}
	if !array {
		base = storage.ArrayPrefix + base + ":0"
	}
	key := NewFactKey(base)
	value, found := reader.LookupFact(key)
	return key, value, found
}

// A join may retain the previous key when only its spelling changed.
func MatchingWriteAlias(reader Reader, name string, left flowvalue.Value) (flowvalue.Value, bool) {
	_, right, ok := lookupWriteAlias(reader, name)
	return right, ok && (left.Known() && right.Known() || flowvalue.SameProofValue(left, right))
}

func characterVariable(reader Reader, name string) bool {
	names := ReaderIdentifierPolicy(reader).Effective()
	name, ok := names.Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return true
	}
	variable, ok := contracts.SystemVariable(name)
	return ok && variable.Storage == contracts.VariableCharacter
}

func CharacterScalarStorage(reader Reader, name string) (string, bool) {
	names := ReaderIdentifierPolicy(reader).Effective()
	canonical, ok := names.Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return "", false
	}
	variable, ok := contracts.SystemVariable(canonical)
	if !ok || variable.Storage != contracts.VariableCharacter || variable.Rank != 0 {
		return "", false
	}
	return flowvalue.AbstractArrayPrefix + canonical + ":", true
}

func CharacterScalarTarget(reader Reader, name string) (string, bool, bool) {
	prefix, character := CharacterScalarStorage(reader, name)
	if !character {
		return "", false, false
	}
	if reader == nil {
		return prefix, true, false
	}
	if ImplicitCharacterTargetDisabled(reader) {
		return prefix, true, false
	}
	target, known := reader.LookupFact(NewFactKey("TARGET"))
	if !known || !target.IsConstant() || target.Min < 0 {
		return prefix, true, false
	}
	return prefix + strconv.Itoa(target.Min), true, true
}

func ImplicitCharacterTargetDisabled(reader Reader) bool {
	if reader == nil {
		return false
	}
	disabled, found := reader.LookupFact(NewFactKey("$CONTEXT:NO_IMPLICIT_TARGET"))
	return found && disabled.IsConstant() && disabled.Min != 0
}

func syncedAliasValue(name string, value flowvalue.Value) flowvalue.Value {
	return flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, name)
}

func InvalidateAbstractArrayFacts(out Editor, prefix string) {
	base, ok := abstractWriteArrayBase(prefix)
	if !ok {
		out.InvalidateFactPrefix(prefix)
		return
	}
	out.DeleteFact(NewFactKey(base))
	out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix + base + ":")
}

func invalidateAbstractZeroAliases(out Editor, base string) {
	if base == "LINECOUNT" {
		out.DeleteFact(NewFactKey(flowvalue.AbstractArrayPrefix + base + ":0"))
		return
	}
	out.RangeFacts(func(fact FactKey, _ flowvalue.Value) bool {
		if zeroElementAlias(fact.Name, base) {
			out.DeleteFact(fact)
		}
		return true
	})
}

func zeroElementAlias(name, base string) bool {
	location := storage.ParseFact(name)
	return location.Base == base && location.AllZeroIndexes()
}

func syncAbstractZeroAlias(out Editor, base string, value flowvalue.Value) {
	if _, declared := DeclaredCharacterArrayRank(out, base); declared {
		return
	}
	if characterVariable(out, base) {
		return
	}
	alias := storage.ArrayPrefix + base + ":0"
	if _, found := out.LookupFact(NewFactKey(alias)); found {
		out.SetFact(NewFactKey(alias), syncedAliasValue(alias, value))
	}
}

func syncAbstractScalarAlias(out Editor, base string, value flowvalue.Value) {
	if _, declared := DeclaredCharacterArrayRank(out, base); declared {
		return
	}
	if characterVariable(out, base) {
		return
	}
	if _, found := out.LookupFact(NewFactKey(base)); found {
		out.SetFact(NewFactKey(base), syncedAliasValue(base, value))
	}
}

func abstractWriteArrayBase(prefix string) (string, bool) {
	location := storage.ParseFact(prefix)
	return location.Base, location.Array && location.Base != ""
}
