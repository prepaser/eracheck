package source

import (
	"crypto/sha256"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type ERDNamePolicy uint8

const (
	ERDNamePolicyExact ERDNamePolicy = iota + 1
	ERDNamePolicyFold
)

type ERDSourceWitness struct {
	Identity string
	Source   string
	SHA256   string
}

type ERDTableWitness struct {
	Variable                     string
	Dimension                    int
	Explicit                     bool
	CaseSensitive                bool
	ContinuationReplacement      string
	ContinuationReplacementKnown bool
	FullSpaceEnabled             bool
	FullSpaceKnown               bool
	Markers                      pkpolicy.SourceMarkerMode
	Debug                        bool
	Sources                      []ERDSourceWitness
}

type ERDDeclarationWitness struct {
	Identity   string
	Source     string
	SHA256     string
	Name       string
	Dimensions []int
	String     bool
	Character  bool
	Ref        bool
}

type ERDNameCapability struct {
	variable        string
	dimension       int
	explicit        bool
	caseSensitive   bool
	policy          ERDNamePolicy
	bound           int
	declarationID   string
	declarationHash [sha256.Size]byte
	tableHash       [sha256.Size]byte
	names           map[int]string
	indices         map[string]int
	seal            [sha256.Size]byte
}

type ERDNameCatalog struct {
	entries map[string]ERDNameCapability
}

func IssueERDNameCapability(table ERDTableWitness, declaration ERDDeclarationWitness, profile pkvalue.EngineProfile, policy ERDNamePolicy) (ERDNameCapability, bool) {
	if profile != pkvalue.EngineEmueraEM || !validERDPolicy(policy) || !validERDTable(table) || !validERDDeclaration(declaration, policy) ||
		!erdNamesEqual(table.Variable, declaration.Name, policy) || !erdDeclarationFits(table, declaration) {
		return ERDNameCapability{}, false
	}
	// ERD keywords are exact even when variable identifiers ignore case.
	table.CaseSensitive = true
	names := make(map[int]string)
	indices := make(map[string]int)
	tableHasher := sha256.New()
	for _, source := range table.Sources {
		if source.Identity == "" || source.Source == "" || source.SHA256 != TextDigest(source.Source) || !validERDSourceIdentity(source.Identity, table) {
			return ERDNameCapability{}, false
		}
		_, _ = tableHasher.Write([]byte(source.Identity))
		_, _ = tableHasher.Write([]byte{0})
		_, _ = tableHasher.Write([]byte(source.SHA256))
		_, _ = tableHasher.Write([]byte{0})
		rows, ok := parseERDSource(source.Source, table)
		if !ok {
			return ERDNameCapability{}, false
		}
		for index, name := range rows {
			if index >= declarationERDBound(table, declaration) {
				return ERDNameCapability{}, false
			}
			if old, exists := names[index]; exists && old != name {
				return ERDNameCapability{}, false
			}
			if old, exists := indices[erdAliasKey(name, table.CaseSensitive)]; exists && old != index {
				return ERDNameCapability{}, false
			}
			if _, exists := names[index]; exists {
				return ERDNameCapability{}, false
			}
			names[index] = name
			indices[erdAliasKey(name, table.CaseSensitive)] = index
		}
	}
	_, _ = tableHasher.Write([]byte{byte(table.Markers), boolByte(table.Debug), boolByte(table.FullSpaceEnabled), boolByte(table.FullSpaceKnown)})
	if len(names) == 0 {
		return ERDNameCapability{}, false
	}
	capability := ERDNameCapability{
		variable: declaration.Name, dimension: table.Dimension, explicit: table.Explicit,
		caseSensitive: table.CaseSensitive, policy: policy, bound: declarationERDBound(table, declaration), declarationID: declaration.Identity,
		declarationHash: sha256.Sum256([]byte(declaration.Source)), tableHash: sha256.Sum256(tableHasher.Sum(nil)), names: names, indices: indices,
	}
	capability.seal = erdCapabilitySeal(capability)
	return capability, true
}

func NewERDNameCatalog(capabilities []ERDNameCapability) (ERDNameCatalog, bool) {
	entries := make(map[string]ERDNameCapability, len(capabilities))
	for _, capability := range capabilities {
		if !capability.valid() {
			return ERDNameCatalog{}, false
		}
		key := erdTableKey(capability.variable, capability.dimension, capability.explicit, capability.policy)
		if _, exists := entries[key]; exists {
			return ERDNameCatalog{}, false
		}
		entries[key] = copyERDNameCapability(capability)
	}
	return ERDNameCatalog{entries: entries}, true
}

func (c ERDNameCatalog) QueryName(variable string, index, dimension int, explicit bool) (string, bool) {
	capability, ok := c.lookup(variable, dimension, explicit)
	if !ok {
		return "", false
	}
	return capability.QueryName(variable, index, dimension, explicit)
}

func (c ERDNameCatalog) QueryIndex(variable, alias string, dimension int, explicit bool) (int, bool) {
	capability, ok := c.lookup(variable, dimension, explicit)
	if !ok {
		return 0, false
	}
	return capability.QueryIndex(variable, alias, dimension, explicit)
}

func (c ERDNameCatalog) Capability(variable string, dimension int, explicit bool) (ERDNameCapability, bool) {
	capability, ok := c.lookup(variable, dimension, explicit)
	if !ok {
		return ERDNameCapability{}, false
	}
	return copyERDNameCapability(capability), true
}

func (c ERDNameCatalog) lookup(variable string, dimension int, explicit bool) (ERDNameCapability, bool) {
	for _, policy := range []ERDNamePolicy{ERDNamePolicyExact, ERDNamePolicyFold} {
		if capability, ok := c.entries[erdTableKey(variable, dimension, explicit, policy)]; ok {
			return capability, true
		}
	}
	return ERDNameCapability{}, false
}

func (c ERDNameCapability) valid() bool {
	return c.variable != "" && c.declarationID != "" && c.caseSensitive && c.bound > 0 && c.dimension >= 1 && c.dimension <= 3 && validERDPolicy(c.policy) &&
		c.declarationHash != [sha256.Size]byte{} && c.tableHash != [sha256.Size]byte{} &&
		len(c.names) > 0 && len(c.names) == len(c.indices) && c.seal == erdCapabilitySeal(c)
}

func (c ERDNameCapability) Valid() bool { return c.valid() }

func (c ERDNameCapability) Variable() string { return c.variable }

func (c ERDNameCapability) Dimension() int { return c.dimension }

func (c ERDNameCapability) Explicit() bool { return c.explicit }

func (c ERDNameCapability) QueryName(variable string, index, dimension int, explicit bool) (string, bool) {
	if !c.valid() || !erdNamesEqual(c.variable, variable, c.policy) || c.dimension != dimension || c.explicit != explicit || index < 0 || index >= c.bound {
		return "", false
	}
	return c.names[index], true
}

func (c ERDNameCapability) QueryIndex(variable, alias string, dimension int, explicit bool) (int, bool) {
	if !c.valid() || !erdNamesEqual(c.variable, variable, c.policy) || c.dimension != dimension || c.explicit != explicit {
		return 0, false
	}
	index, ok := c.indices[erdAliasKey(alias, c.caseSensitive)]
	if ok && index >= 0 && index < c.bound {
		return index, true
	}
	return -1, true
}

func copyERDNameCapability(capability ERDNameCapability) ERDNameCapability {
	copy := capability
	copy.names = make(map[int]string, len(capability.names))
	for index, name := range capability.names {
		copy.names[index] = name
	}
	copy.indices = make(map[string]int, len(capability.indices))
	for name, index := range capability.indices {
		copy.indices[name] = index
	}
	return copy
}

func validERDPolicy(policy ERDNamePolicy) bool {
	return policy == ERDNamePolicyExact || policy == ERDNamePolicyFold
}

func validERDTable(table ERDTableWitness) bool {
	return strings.TrimSpace(table.Variable) != "" && table.Dimension >= 1 && table.Dimension <= 3 && len(table.Sources) > 0
}

func validERDSourceIdentity(identity string, table ERDTableWitness) bool {
	base := filepath.Base(identity)
	expected := strings.TrimSpace(table.Variable)
	if table.Explicit {
		expected += "@" + strconv.Itoa(table.Dimension)
	}
	expected += ".ERD"
	return strings.EqualFold(base, expected)
}

func validERDDeclaration(declaration ERDDeclarationWitness, policy ERDNamePolicy) bool {
	if declaration.Identity == "" || declaration.Source == "" || declaration.SHA256 != TextDigest(declaration.Source) ||
		declaration.Name == "" || declaration.Ref || declaration.Character || len(declaration.Dimensions) == 0 || len(declaration.Dimensions) > 3 {
		return false
	}
	name, dimensions, stringValue, ref, character, ok := parseERDDeclaration(declaration.Source)
	if !ok || !erdNamesEqual(name, declaration.Name, policy) || stringValue != declaration.String || ref || character || len(dimensions) != len(declaration.Dimensions) {
		return false
	}
	for index, value := range dimensions {
		if value <= 0 || value != declaration.Dimensions[index] {
			return false
		}
	}
	return true
}

func erdDeclarationFits(table ERDTableWitness, declaration ERDDeclarationWitness) bool {
	if !table.Explicit {
		return table.Dimension == 1 && len(declaration.Dimensions) == 1
	}
	return table.Dimension <= len(declaration.Dimensions)
}

func declarationERDBound(table ERDTableWitness, declaration ERDDeclarationWitness) int {
	if !erdDeclarationFits(table, declaration) || table.Dimension < 1 || table.Dimension > len(declaration.Dimensions) {
		return 0
	}
	return declaration.Dimensions[table.Dimension-1]
}

func erdCapabilitySeal(capability ERDNameCapability) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("eracheck/erd-name/v1\x00"))
	_, _ = hash.Write([]byte(capability.variable))
	_, _ = hash.Write([]byte(capability.declarationID))
	_, _ = hash.Write(capability.declarationHash[:])
	_, _ = hash.Write(capability.tableHash[:])
	_, _ = hash.Write([]byte{0, byte(capability.dimension), boolByte(capability.explicit), boolByte(capability.caseSensitive), byte(capability.policy)})
	_, _ = hash.Write([]byte(strconv.Itoa(capability.bound)))
	indices := make([]int, 0, len(capability.names))
	for index := range capability.names {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		_, _ = hash.Write([]byte(strconv.Itoa(index)))
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(capability.names[index]))
		_, _ = hash.Write([]byte{0})
	}
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func erdTableKey(variable string, dimension int, explicit bool, policy ERDNamePolicy) string {
	return erdPolicyKey(variable, policy) + "\x00" + strconv.Itoa(dimension) + "\x00" + strconv.FormatBool(explicit)
}

func erdPolicyKey(value string, policy ERDNamePolicy) string {
	if policy == ERDNamePolicyFold {
		return strings.ToUpper(value)
	}
	return value
}

func erdNamesEqual(left, right string, policy ERDNamePolicy) bool {
	return erdPolicyKey(left, policy) == erdPolicyKey(right, policy) && strings.TrimSpace(left) != "" && strings.TrimSpace(right) != ""
}

func erdAliasKey(value string, caseSensitive bool) string {
	if caseSensitive {
		return value
	}
	return strings.ToUpper(strings.TrimSpace(value))
}

func parseERDSource(source string, metadata ...ERDTableWitness) (map[int]string, bool) {
	rows := make(map[int]string)
	metadataProvided := len(metadata) > 0
	table := ERDTableWitness{ContinuationReplacement: " ", ContinuationReplacementKnown: true, FullSpaceEnabled: true, FullSpaceKnown: true}
	if metadataProvided {
		table = metadata[0]
		if !table.ContinuationReplacementKnown && strings.ContainsAny(source, "{}") {
			return nil, false
		}
		if !table.FullSpaceKnown && strings.ContainsRune(source, '\u3000') {
			return nil, false
		}
		if !table.ContinuationReplacementKnown && table.ContinuationReplacement == "" {
			table.ContinuationReplacement = " "
		} else if !table.ContinuationReplacementKnown {
			table.ContinuationReplacementKnown = true
		}
	}
	fullSpaceEnabled := table.FullSpaceEnabled
	if !table.FullSpaceKnown {
		fullSpaceEnabled = true
	}
	fullSpace := runtimelex.FullSpaceEnabled
	if !fullSpaceEnabled {
		fullSpace = runtimelex.FullSpaceDisabled
	}
	logical := runtimelex.Lines(source, runtimelex.Policy{
		Replacement:      table.ContinuationReplacement,
		ReplacementKnown: table.ContinuationReplacementKnown,
		FullSpace:        fullSpace,
		Markers:          pkpolicy.RuntimeMarkerMode(table.Markers), Debug: table.Debug,
	})
	if !logical.Complete || logical.Error != nil || logical.Ambiguous {
		return nil, false
	}
	for _, logicalLine := range logical.Rows {
		prefix := " \t"
		if fullSpaceEnabled {
			prefix += "\u3000"
		}
		line := strings.TrimLeft(logicalLine.Text, prefix)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			return nil, false
		}
		index, err := strconv.Atoi(strings.Trim(parts[0], " \t\r\n\v\f"))
		name := parts[1]
		if err != nil || index < 0 || name == "" || strings.ContainsAny(name, "\r\n") {
			return nil, false
		}
		if _, exists := rows[index]; exists {
			return nil, false
		}
		rows[index] = name
	}
	return rows, len(rows) > 0
}

func ParseERDSource(source string, metadata ...ERDTableWitness) (map[int]string, bool) {
	return parseERDSource(source, metadata...)
}

func parseERDDeclaration(source string) (string, []int, bool, bool, bool, bool) {
	line := strings.TrimSpace(erdStripComment(strings.TrimSpace(source)))
	fields := strings.Fields(line)
	if len(fields) == 0 || fields[0] != "#DIM" && fields[0] != "#DIMS" {
		return "", nil, false, false, false, false
	}
	body := strings.TrimSpace(line[len(fields[0]):])
	if equal := strings.IndexByte(body, '='); equal >= 0 {
		body = strings.TrimSpace(body[:equal])
	}
	parts := strings.Split(body, ",")
	if len(parts) == 0 {
		return "", nil, false, false, false, false
	}
	words := strings.Fields(strings.TrimSpace(parts[0]))
	if len(words) == 0 {
		return "", nil, false, false, false, false
	}
	name := words[len(words)-1]
	if !validERDIdentifier(name) {
		return "", nil, false, false, false, false
	}
	var ref, character bool
	for _, modifier := range words[:len(words)-1] {
		switch strings.ToUpper(modifier) {
		case "REF":
			ref = true
		case "CHARADATA":
			character = true
		case "GLOBAL", "CONST", "PRIVATE", "STATIC", "DYNAMIC", "SAVEDATA":
		default:
			return "", nil, false, false, false, false
		}
	}
	dimensions := make([]int, len(parts)-1)
	for index, part := range parts[1:] {
		value, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || value <= 0 {
			return "", nil, false, false, false, false
		}
		dimensions[index] = value
	}
	return name, dimensions, fields[0] == "#DIMS", ref, character, len(dimensions) > 0
}

func validERDIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || index > 0 && r >= '0' && r <= '9' || r >= 0x80) {
			return false
		}
	}
	return true
}

func erdStripComment(source string) string {
	quoted := false
	for index, r := range source {
		switch r {
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				return source[:index]
			}
		}
	}
	return source
}
