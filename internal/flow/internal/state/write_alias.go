package state

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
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
	value, found := reader.LookupFact(NewFactKey(name))
	if found {
		return value, found
	}
	if strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
		return lookupAbstractArrayWriteFact(reader, name)
	}
	if strings.HasPrefix(name, "$") {
		return value, false
	}
	if _, declared := DeclaredCharacterArrayRank(reader, name); declared {
		return flowvalue.Value{}, false
	}
	if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(name, ReaderIdentifierPolicy(reader)); character {
		return flowvalue.Value{}, false
	}
	alias := storage.ArrayPrefix + name + ":0"
	return reader.LookupFact(NewFactKey(alias))
}

func lookupAbstractArrayWriteFact(reader Reader, name string) (flowvalue.Value, bool) {
	value, found := reader.LookupFact(NewFactKey(name))
	if found || !strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
		return value, found
	}
	location := storage.ParseFact(name)
	if !location.IsZeroElement() {
		return value, found
	}
	base := location.Base
	if _, declared := DeclaredCharacterArrayRank(reader, base); declared {
		return flowvalue.Value{}, false
	}
	if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, ReaderIdentifierPolicy(reader)); character {
		return flowvalue.Value{}, false
	}
	return reader.LookupFact(NewFactKey(base))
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
	if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, ReaderIdentifierPolicy(out)); character {
		return
	}
	alias := storage.ArrayPrefix + base + ":0"
	if _, found := out.LookupFact(NewFactKey(alias)); found {
		out.SetFact(NewFactKey(alias), flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, alias, value.Dependencies))
	}
}

func syncAbstractScalarAlias(out Editor, base string, value flowvalue.Value) {
	if _, declared := DeclaredCharacterArrayRank(out, base); declared {
		return
	}
	if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, ReaderIdentifierPolicy(out)); character {
		return
	}
	if _, found := out.LookupFact(NewFactKey(base)); found {
		out.SetFact(NewFactKey(base), flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, base, value.Dependencies))
	}
}

func abstractWriteArrayBase(prefix string) (string, bool) {
	location := storage.ParseFact(prefix)
	return location.Base, location.Array && location.Base != ""
}
