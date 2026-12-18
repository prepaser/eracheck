package storage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

const ArrayPrefix = "$ARRAY:"

func ArrayFact(base string, indexes []int) string {
	var key strings.Builder
	key.Grow(len(ArrayPrefix) + len(base) + 2*len(indexes))
	key.WriteString(ArrayPrefix)
	key.WriteString(base)
	for _, index := range indexes {
		key.WriteByte(':')
		key.WriteString(strconv.Itoa(index))
	}
	return key.String()
}

type FactLocation struct {
	Base    string
	Indexes string
	Array   bool
	Indexed bool
}

func (f FactLocation) IsZeroElement() bool {
	return f.Array && f.Indexed && f.Base != "" && f.Indexes == "0"
}

func (f FactLocation) AllZeroIndexes() bool {
	if !f.Array || !f.Indexed || f.Base == "" || f.Indexes == "" {
		return false
	}
	for index := range strings.SplitSeq(f.Indexes, ":") {
		if index != "0" {
			return false
		}
	}
	return true
}

func (f FactLocation) String() string {
	if !f.Array {
		return f.Base
	}
	if f.Indexed {
		return ArrayPrefix + f.Base + ":" + f.Indexes
	}
	return ArrayPrefix + f.Base
}

func (f FactLocation) ExactIndexes() bool {
	if !f.Array || !f.Indexed || f.Base == "" {
		return false
	}
	for part := range strings.SplitSeq(f.Indexes, ":") {
		index, err := strconv.Atoi(part)
		if err != nil || index < 0 || strconv.Itoa(index) != part {
			return false
		}
	}
	return true
}

func FactsMayOverlap(left, right string) bool {
	if left == right {
		return true
	}
	a, b := ParseFact(left), ParseFact(right)
	aArray := a.Array && a.Base != ""
	bArray := b.Array && b.Base != ""
	switch {
	case aArray && bArray:
		if a.Base != b.Base {
			return false
		}
		if !a.Indexed || !b.Indexed {
			return true
		}
		// Implicit and explicit character selectors use different ranks.
		return strings.Count(a.Indexes, ":") != strings.Count(b.Indexes, ":") ||
			!a.ExactIndexes() || !b.ExactIndexes()
	case aArray:
		return a.Base == right
	case bArray:
		return left == b.Base
	default:
		return false
	}
}

func ParseFact(name string) FactLocation {
	rest, array := strings.CutPrefix(name, ArrayPrefix)
	if !array {
		return FactLocation{Base: name}
	}
	base, indexes, indexed := strings.Cut(rest, ":")
	return FactLocation{Base: base, Indexes: indexes, Array: true, Indexed: indexed}
}

func IsLocalBase(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "LOCAL", "LOCALS", "ARG", "ARGS":
		return true
	default:
		return false
	}
}

func SplitQualifiedName(name string) (string, string, bool) {
	base, owner, found := strings.Cut(strings.TrimSpace(name), "@")
	if !found || base == "" || owner == "" || strings.Contains(owner, "@") {
		return "", "", false
	}
	return base, owner, true
}

func SplitQualifiedLocal(name string) (string, string, bool) {
	base, owner, valid := SplitQualifiedName(name)
	return base, owner, valid && IsLocalBase(base)
}

func ScopedName(names policy.NamePolicy, raw, owner string) (string, bool) {
	base, qualifier, qualified := SplitQualifiedLocal(raw)
	if !qualified {
		return names.Normalize(policy.NameVariables, raw)
	}
	if owner != "" && (qualifier == owner || names.Equal(policy.NameFunctions, qualifier, owner)) {
		return names.Normalize(policy.NameVariables, base)
	}
	base, baseKnown := names.Normalize(policy.NameVariables, base)
	qualifier, ownerKnown := names.Normalize(policy.NameFunctions, qualifier)
	if !baseKnown || !ownerKnown || base == "" || qualifier == "" {
		return "", false
	}
	return base + "@" + qualifier, true
}
