package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"unicode"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type NameMatch uint8

const (
	NameMatchUnknown NameMatch = iota
	NameMatchFold
	NameMatchExact
)

type NameNamespace uint8

const (
	NameVariables NameNamespace = iota
	NameFunctions
	NameLabels
)

type NamePolicy struct {
	Variables         NameMatch
	Functions         NameMatch
	Labels            NameMatch
	OrdinalIgnoreCase bool
	CommonFold        bool
	CultureSensitive  bool
	Configured        bool
}

func DefaultNamePolicy() NamePolicy {
	return NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
}

func (p NamePolicy) Effective() NamePolicy {
	if !p.Configured && p.Variables == NameMatchUnknown && p.Functions == NameMatchUnknown && p.Labels == NameMatchUnknown {
		return DefaultNamePolicy()
	}
	return p
}

func (p NamePolicy) Match(namespace NameNamespace) NameMatch { return p.match(namespace) }

func (p NamePolicy) match(namespace NameNamespace) NameMatch {
	switch namespace {
	case NameFunctions:
		return p.Functions
	case NameLabels:
		return p.Labels
	default:
		return p.Variables
	}
}

func (p NamePolicy) Normalize(namespace NameNamespace, input string) (string, bool) {
	p = p.Effective()
	input = trimDefaultSyntaxSpace(input)
	return p.NormalizeLiteral(namespace, input)
}

func (p NamePolicy) NormalizeLiteral(namespace NameNamespace, input string) (string, bool) {
	p = p.Effective()
	switch p.match(namespace) {
	case NameMatchFold:
		if p.CultureSensitive && legacyFoldAmbiguous(input) || p.CommonFold && commonFoldAmbiguous(input) {
			return "", false
		}
		if p.OrdinalIgnoreCase {
			return OrdinalIgnoreCaseFold(input), true
		}
		return strings.ToUpper(input), true
	case NameMatchExact:
		return input, true
	default:
		return "", false
	}
}

func (p NamePolicy) NormalizeDefinition(namespace NameNamespace, input string) (string, bool) {
	p = p.Effective()
	if namespace != NameFunctions {
		return p.Normalize(namespace, input)
	}
	input = trimDefaultSyntaxSpace(input)
	definitionMatch := p.match(NameVariables)
	if definitionMatch == NameMatchUnknown && p.match(NameFunctions) == NameMatchExact {
		definitionMatch = NameMatchExact
	}
	switch definitionMatch {
	case NameMatchFold:
		if p.CultureSensitive && legacyFoldAmbiguous(input) || p.CommonFold && commonFoldAmbiguous(input) {
			return "", false
		}
		if p.OrdinalIgnoreCase {
			return OrdinalIgnoreCaseFold(input), true
		}
		return strings.ToUpper(input), true
	case NameMatchExact:
		return input, true
	default:
		return "", false
	}
}

func CultureAmbiguous(input string) bool { return strings.ContainsRune(input, 'i') }

func legacyFoldAmbiguous(input string) bool {
	return CultureAmbiguous(input) || runtimelex.LegacyCaseMappingAmbiguous(input)
}

func cultureAmbiguousAliases(input string) []string {
	if !CultureAmbiguous(input) || runtimelex.LegacyCaseMappingAmbiguous(input) {
		return nil
	}
	aliases := []string{strings.ToUpper(input)}
	turkish := strings.Map(func(r rune) rune {
		if r == 'i' {
			return '\u0130'
		}
		return unicode.ToUpper(r)
	}, input)
	if turkish != aliases[0] {
		aliases = append(aliases, turkish)
	}
	return aliases
}

// DefinitionAliases enumerates possible spellings when definition folding depends on culture.
func (p NamePolicy) DefinitionAliases(input string) []string {
	p = p.Effective()
	if p.Variables != NameMatchFold || !p.CultureSensitive || p.CommonFold && commonFoldAmbiguous(input) {
		return nil
	}
	return cultureAmbiguousAliases(input)
}

// LabelKeys returns every possible lookup key, or false when they cannot be enumerated.
func (p NamePolicy) LabelKeys(input string) ([]string, bool) {
	p = p.Effective()
	input = trimDefaultSyntaxSpace(input)
	if normalized, known := p.Normalize(NameLabels, input); known {
		return []string{normalized}, true
	}
	if p.match(NameLabels) == NameMatchFold && p.CultureSensitive && CultureAmbiguous(input) &&
		(!p.CommonFold || !commonFoldAmbiguous(input)) {
		aliases := cultureAmbiguousAliases(input)
		return aliases, len(aliases) != 0
	}
	return nil, false
}

// LabelRelation reports whether two label spellings can or must resolve to the same key.
func (p NamePolicy) LabelRelation(left, right string) (bool, bool) {
	p = p.Effective()
	left, right = trimDefaultSyntaxSpace(left), trimDefaultSyntaxSpace(right)
	if left == "" || right == "" {
		return false, false
	}
	if left == right {
		return true, true
	}
	l, lok := p.Normalize(NameLabels, left)
	r, rok := p.Normalize(NameLabels, right)
	if lok && rok {
		return l == r, l == r
	}
	if p.match(NameLabels) != NameMatchFold || p.CommonFold && (commonFoldAmbiguous(left) || commonFoldAmbiguous(right)) {
		return true, false
	}
	aliases := func(value, normalized string, known bool) []string {
		if known {
			return []string{normalized}
		}
		return cultureAmbiguousAliases(value)
	}
	leftAliases, rightAliases := aliases(left, l, lok), aliases(right, r, rok)
	if len(leftAliases) == 0 || len(rightAliases) == 0 {
		return true, false
	}
	for _, a := range leftAliases {
		if slices.Contains(rightAliases, a) {
			return true, false
		}
	}
	return false, false
}

func InvariantUpper(input string) string {
	return strings.Map(func(r rune) rune {
		if r == '\u0131' {
			return r
		}
		return unicode.ToUpper(r)
	}, input)
}

func SpriteResourceKey(input string, profile pkvalue.EngineProfile) (string, bool) {
	if input == "" {
		return "", false
	}
	switch profile {
	case pkvalue.EngineEmueraEM:
		return InvariantUpper(input), true
	case pkvalue.EngineCommon, pkvalue.EngineEmuera1824:
		for _, r := range input {
			if r > 0x7f {
				return "", false
			}
		}
		if CultureAmbiguous(input) {
			return "", false
		}
		return strings.ToUpper(input), true
	default:
		return "", false
	}
}

func commonFoldAmbiguous(input string) bool {
	for _, r := range input {
		if r == 0x0131 || ordinalIgnoreCaseDistinct(r) && unicode.ToUpper(r) != r {
			return true
		}
	}
	return false
}

func OrdinalIgnoreCaseFold(input string) string {
	return strings.Map(func(r rune) rune {
		if ordinalIgnoreCaseDistinct(r) {
			return r
		}
		canonical := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if !ordinalIgnoreCaseDistinct(next) && next < canonical {
				canonical = next
			}
		}
		return canonical
	}, input)
}

func ordinalIgnoreCaseDistinct(input rune) bool {
	switch input {
	case 0x017f, 0x1e9e, 0x1fd3, 0x1fe3, 0x2126, 0x212a, 0x212b, 0x3f4, 0xfb06:
		return true
	}
	return input >= 0x16ebb && input <= 0x16ed3
}

func (p NamePolicy) Equal(namespace NameNamespace, left, right string) bool {
	left, leftOK := p.Normalize(namespace, left)
	right, rightOK := p.Normalize(namespace, right)
	return leftOK && rightOK && left == right
}

func (p NamePolicy) ForSourceNamesSupported() bool {
	p = p.Effective()
	return p.Variables == NameMatchFold && p.Functions == NameMatchFold && p.Labels == NameMatchFold
}

func (p NamePolicy) ForSourceNamesKnown() bool {
	p = p.Effective()
	return p.Variables != NameMatchUnknown && p.Functions != NameMatchUnknown && p.Labels != NameMatchUnknown
}

func KeyWithPolicy(input string, p NamePolicy, namespace NameNamespace) string {
	if normalized, ok := p.Normalize(namespace, input); ok {
		return normalized
	}
	return ""
}

func (p NamePolicy) Revision() string {
	p = p.Effective()
	if !p.OrdinalIgnoreCase && !p.CommonFold && !p.CultureSensitive {
		if p.Variables <= NameMatchExact && p.Functions <= NameMatchExact && p.Labels <= NameMatchExact {
			return knownNamePolicyRevisions[int(p.Variables)*9+int(p.Functions)*3+int(p.Labels)]
		}
		return namePolicyRevisionFallbackWithCulture(p.Variables, p.Functions, p.Labels, p.CultureSensitive)
	}
	if p.CommonFold {
		return namePolicyRevisionFallbackWithOptions(p.Variables, p.Functions, p.Labels, p.OrdinalIgnoreCase, p.CommonFold, p.CultureSensitive)
	}
	return namePolicyRevisionFallbackWithOrdinal(p.Variables, p.Functions, p.Labels, p.OrdinalIgnoreCase, p.CultureSensitive)
}

func namePolicyRevisionFallback(variables, functions, labels NameMatch) string {
	h := sha256.New()
	h.Write([]byte{byte(variables), byte(functions), byte(labels)})
	return hex.EncodeToString(h.Sum(nil))
}
func namePolicyRevisionFallbackWithOrdinal(variables, functions, labels NameMatch, ordinal, culture bool) string {
	h := sha256.New()
	h.Write([]byte{byte(variables), byte(functions), byte(labels), namePolicyBoolByte(ordinal), namePolicyBoolByte(culture)})
	return hex.EncodeToString(h.Sum(nil))
}
func namePolicyRevisionFallbackWithCulture(variables, functions, labels NameMatch, culture bool) string {
	if !culture {
		return namePolicyRevisionFallback(variables, functions, labels)
	}
	h := sha256.New()
	h.Write([]byte{byte(variables), byte(functions), byte(labels), namePolicyBoolByte(culture)})
	return hex.EncodeToString(h.Sum(nil))
}
func namePolicyRevisionFallbackWithOptions(variables, functions, labels NameMatch, ordinal, common, culture bool) string {
	h := sha256.New()
	h.Write([]byte{byte(variables), byte(functions), byte(labels), namePolicyBoolByte(ordinal), namePolicyBoolByte(common)})
	if culture {
		h.Write([]byte{namePolicyBoolByte(culture)})
	}
	return hex.EncodeToString(h.Sum(nil))
}
func namePolicyBoolByte(input bool) byte {
	if input {
		return 1
	}
	return 0
}

var knownNamePolicyRevisions = makeKnownNamePolicyRevisions()

func makeKnownNamePolicyRevisions() [27]string {
	var revisions [27]string
	for variables := NameMatchUnknown; variables <= NameMatchExact; variables++ {
		for functions := NameMatchUnknown; functions <= NameMatchExact; functions++ {
			for labels := NameMatchUnknown; labels <= NameMatchExact; labels++ {
				index := int(variables)*9 + int(functions)*3 + int(labels)
				revisions[index] = namePolicyRevisionFallback(variables, functions, labels)
			}
		}
	}
	return revisions
}

func trimDefaultSyntaxSpace(input string) string {
	return strings.Trim(input, " \t\u3000")
}
