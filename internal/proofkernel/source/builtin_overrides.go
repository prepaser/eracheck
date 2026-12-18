package source

import (
	"sort"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func builtinOverrides(reader Reader) []string {
	if snapshot, ok := reader.(*forSourceSnapshotReader); ok {
		return snapshot.builtinNames
	}
	if source, ok := reader.(interface{ BuiltinOverrides() []string }); ok {
		names := append([]string(nil), source.BuiltinOverrides()...)
		sort.Strings(names)
		return names
	}
	return nil
}

func builtinOverridesKey(reader Reader) string {
	if snapshot, ok := reader.(*forSourceSnapshotReader); ok {
		return snapshot.builtinKey
	}
	return overrideKey(builtinOverrides(reader))
}

func overrideKey(names []string) string {
	var key strings.Builder
	for _, name := range names {
		key.WriteString(strconv.Itoa(len(name)))
		key.WriteByte(':')
		key.WriteString(name)
	}
	return key.String()
}

func (c *Catalog) constantBuiltin(reader Reader, names policy.NamePolicy) builtinResolver {
	if c.incomplete || functionNamesOpaque(reader) || !names.ForSourceNamesKnown() {
		return nil
	}
	shadowed := make(map[string]bool, len(c.headers))
	for raw := range c.headers {
		name, known := names.Normalize(policy.NameFunctions, raw)
		if !known {
			return nil
		}
		shadowed[name] = true
	}
	for _, raw := range builtinOverrides(reader) {
		name, known := names.Normalize(policy.NameFunctions, raw)
		if !known {
			return nil
		}
		shadowed[name] = true
	}
	return func(raw string, args []int) (int, bool) {
		name, known := names.Normalize(policy.NameFunctions, raw)
		if !known || shadowed[name] || !contracts.ConstantIntegerBuiltin(name, value.EngineCommon, len(args)) {
			return 0, false
		}
		return value.IntegerBuiltin(name, args)
	}
}

func (c *DeclarationCatalog) BuiltinOverridden(name string) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || builtinOverridesKey(c.reader) != c.builtinOverrideKey {
		return true
	}
	for _, raw := range builtinOverrides(c.reader) {
		override, known := c.namePolicy.Normalize(policy.NameFunctions, raw)
		if !known || override == name {
			return true
		}
	}
	return false
}
