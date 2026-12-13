package source

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const (
	existVarInteger = 1 << iota
	existVarString
	existVarConst
	existVarArray2D
	existVarArray3D
)

// ExistVarDeclarationEvidence is source-bound evidence for one global
// declaration that can contribute an exact EXISTVAR result.
type ExistVarDeclarationEvidence struct {
	Identity string
	Source   string
	SHA256   string
	Name     string
}

// ExistVarCatalog contains only independently authenticated exact EXISTVAR
// entries. Its contents are intentionally exposed through capabilities.
type ExistVarCatalog struct{ values map[string]int }

// ExistVarCapability is an opaque authenticated type mask for one literal
// variable name.
type ExistVarCapability struct {
	name string
	mask int
	seal [sha256.Size]byte
}

// NewExistVarCatalog builds a catalog from generated non-local system
// variables and unique complete global or ERH declarations.
func NewExistVarCatalog(evidence []ExistVarDeclarationEvidence) (ExistVarCatalog, bool) {
	values := existVarSystemValues()
	identities := make(map[string]bool, len(evidence))
	for _, item := range evidence {
		digest := sha256.Sum256([]byte(item.Source))
		if strings.TrimSpace(item.Identity) == "" || item.SHA256 != hex.EncodeToString(digest[:]) ||
			identities[item.Identity] {
			return ExistVarCatalog{}, false
		}
		identities[item.Identity] = true
		name, mask, global, ok := parseExistVarDeclaration(item.Source)
		if !ok || !global && !existVarHeaderIdentity(item.Identity) {
			continue
		}
		if pkpolicy.OrdinalIgnoreCaseFold(item.Name) != name {
			return ExistVarCatalog{}, false
		}
		if _, duplicate := values[name]; duplicate {
			return ExistVarCatalog{}, false
		}
		values[name] = mask
	}
	return ExistVarCatalog{values: values}, true
}

// Query returns an exact mask only for a literal name represented by this
// authenticated catalog.
func (c ExistVarCatalog) Query(name string) (ExistVarCapability, bool) {
	name = pkpolicy.OrdinalIgnoreCaseFold(name)
	mask, ok := c.values[name]
	if !ok {
		return ExistVarCapability{}, false
	}
	return newExistVarCapability(name, mask), true
}

// Value returns the authenticated EXISTVAR mask.
func (c ExistVarCapability) Value() (int, bool) {
	if c.name == "" || c.mask <= 0 || c.mask > 31 || c.seal != existVarCapabilitySeal(c.name, c.mask) {
		return 0, false
	}
	return c.mask, true
}

// Matches verifies that a capability still authenticates one exact query.
func (c ExistVarCapability) Matches(name string, mask int) bool {
	value, ok := c.Value()
	return ok && c.name == pkpolicy.OrdinalIgnoreCaseFold(name) && value == mask
}

func (c ExistVarCapability) Valid() bool {
	_, ok := c.Value()
	return ok
}

func existVarSystemValues() map[string]int {
	specs := contracts.SystemVariableSpecs()
	values := make(map[string]int, len(specs))
	for _, variable := range specs {
		if !variable.Modeled || variable.Storage == contracts.VariableLocal {
			continue
		}
		values[variable.Name] = existVarMask(variable.Value == contracts.VariableString, variable.Constant, variable.Rank)
	}
	return values
}

func parseExistVarDeclaration(source string) (string, int, bool, bool) {
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" && command != "#DIMS" {
		return "", 0, false, false
	}
	fields := strings.Fields(sourceTrimSpace(source))
	if len(fields) == 0 || pkpolicy.OrdinalIgnoreCaseFold(fields[0]) != command {
		return "", 0, false, false
	}
	head, ok := existVarDeclarationHead(rest)
	if !ok {
		return "", 0, false, false
	}
	parts := splitTopLevel(head, ',')
	if len(parts) == 0 {
		return "", 0, false, false
	}
	name, constant, global, ok := existVarDeclarationName(parts[0])
	if !ok || !existVarDimensions(parts[1:]) {
		return "", 0, false, false
	}
	return name, existVarMask(command == "#DIMS" && !sourceSharpAmbiguous(source), constant, uint8(len(parts)-1)), global, true
}

func ParseExistVarDeclaration(source string) (string, int, bool, bool) {
	return parseExistVarDeclaration(source)
}

func key(value string) string { return strings.ToUpper(strings.TrimSpace(value)) }

func sourceDeclarationEqual(source string) int {
	left, _ := splitTopLevelEqual(source)
	if left == source {
		return -1
	}
	return len(left)
}

func sourceConstantInteger(source string) (int, bool) {
	value, ok := sourceConstant(source, pkpolicy.DefaultNamePolicy())
	return value.Min, ok && value.Kind == pkvalue.Integer && value.Constant()
}

func sourceIdentifier(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	first := true
	for _, character := range value {
		if character == '_' || unicode.IsLetter(character) || !first && unicode.IsDigit(character) {
			first = false
			continue
		}
		return false
	}
	return true
}

func existVarDeclarationHead(source string) (string, bool) {
	equal := sourceDeclarationEqual(source)
	if equal < 0 {
		return source, true
	}
	head, initializer := source[:equal], strings.TrimSpace(source[equal+1:])
	return head, initializer != ""
}

func existVarDeclarationName(source string) (string, bool, bool, bool) {
	fields := strings.Fields(strings.TrimSpace(source))
	if len(fields) == 0 || !sourceIdentifier(fields[len(fields)-1]) {
		return "", false, false, false
	}
	constant, global := false, false
	for _, modifier := range fields[:len(fields)-1] {
		switch key(modifier) {
		case "CONST":
			if constant {
				return "", false, false, false
			}
			constant = true
		case "GLOBAL":
			if global {
				return "", false, false, false
			}
			global = true
		default:
			return "", false, false, false
		}
	}
	return pkpolicy.OrdinalIgnoreCaseFold(fields[len(fields)-1]), constant, global, true
}

func existVarDimensions(dimensions []string) bool {
	if len(dimensions) > 3 {
		return false
	}
	for _, dimension := range dimensions {
		value, ok := sourceConstantInteger(strings.TrimSpace(dimension))
		if !ok || value <= 0 {
			return false
		}
	}
	return true
}

func existVarMask(stringValue, constant bool, rank uint8) int {
	mask := existVarInteger
	if stringValue {
		mask = existVarString
	}
	if constant {
		mask |= existVarConst
	}
	switch rank {
	case 2:
		mask |= existVarArray2D
	case 3:
		mask |= existVarArray3D
	}
	return mask
}

func existVarHeaderIdentity(identity string) bool {
	identity = strings.ToUpper(strings.TrimSpace(identity))
	return strings.HasSuffix(identity, ".ERH") || strings.Contains(identity, ".ERH:")
}

func newExistVarCapability(name string, mask int) ExistVarCapability {
	return ExistVarCapability{name: name, mask: mask, seal: existVarCapabilitySeal(name, mask)}
}

func existVarCapabilitySeal(name string, mask int) [sha256.Size]byte {
	return sha256.Sum256([]byte(pkpolicy.OrdinalIgnoreCaseFold(name) + "\x00" + strconv.Itoa(mask)))
}
