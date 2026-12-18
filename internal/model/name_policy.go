package model

import (
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

// NameMatch describes how one runtime identifier namespace is resolved.
// Unknown deliberately has no normalization: callers must not use a name
// fact when the runtime policy is unavailable.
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

// NamePolicy is the immutable identifier policy selected by the runtime
// loader. Builtin keywords are not part of this policy; they have their own
// contract namespace.
type NamePolicy struct {
	Variables         NameMatch
	Functions         NameMatch
	Labels            NameMatch
	OrdinalIgnoreCase bool
	CommonFold        bool
	// CultureSensitive marks legacy case folding that depends on the runtime's
	// current culture and casing tables.
	CultureSensitive bool
	Configured       bool
}

func NamePolicyForRuntime(settings RuntimeSettings) NamePolicy {
	if !settings.Loaded {
		variable := NameMatchFold
		if settings.IgnoreCase == TriDisabled {
			variable = NameMatchExact
		}
		function := variable
		if variable == NameMatchFold && settings.CompatiFunctionNoignoreCase == TriEnabled {
			function = NameMatchExact
		}
		return NamePolicy{Variables: variable, Functions: function, Labels: variable,
			CultureSensitive: variable == NameMatchFold}
	}
	if settings.IgnoreCase == TriUnknown {
		return NamePolicy{Configured: true}
	}
	variable := NameMatchExact
	if settings.IgnoreCase == TriEnabled {
		variable = NameMatchFold
	}
	function := variable
	if variable == NameMatchFold && settings.Engine == "common" && settings.CompatiFunctionNoignoreCase == TriEnabled {
		function = NameMatchUnknown
	} else if variable == NameMatchFold && settings.Engine != "emuera-em" {
		if settings.CompatiFunctionNoignoreCase == TriEnabled {
			function = NameMatchExact
		} else if settings.CompatiFunctionNoignoreCase == TriUnknown {
			function = NameMatchUnknown
		}
	}
	return NamePolicy{
		Variables: variable, Functions: function, Labels: variable,
		OrdinalIgnoreCase: settings.Engine == "emuera-em" && variable == NameMatchFold,
		CommonFold:        settings.Engine == "common" && variable == NameMatchFold,
		CultureSensitive:  settings.Engine != "emuera-em" && variable == NameMatchFold,
		Configured:        true,
	}
}

func (p NamePolicy) Match(namespace NameNamespace) NameMatch {
	switch namespace {
	case NameFunctions:
		return p.Functions
	case NameLabels:
		return p.Labels
	default:
		return p.Variables
	}
}

func (p NamePolicy) Known(namespace NameNamespace) bool {
	return p.Match(namespace) != NameMatchUnknown
}

func (p NamePolicy) Normalize(namespace NameNamespace, value string) (string, bool) {
	if namespace != NameLabels {
		value = TrimSyntaxSpace(value, DefaultSyntaxPolicy())
	}
	switch p.Match(namespace) {
	case NameMatchFold:
		if p.CultureSensitive && LegacyFoldAmbiguous(value) {
			return "", false
		}
		if p.CommonFold && CommonFoldAmbiguous(value) {
			return "", false
		}
		if p.OrdinalIgnoreCase {
			return OrdinalIgnoreCaseFold(value), true
		}
		return strings.ToUpper(value), true
	case NameMatchExact:
		return value, true
	default:
		return "", false
	}
}

// NormalizeDefinition applies the variable-name registration rule to a
// definition. Runtime function lookup may use a different function-name rule
// (ICVariable versus ICFunction), so callers must use this only when adding a
// function or its owner to a catalog.
func (p NamePolicy) NormalizeDefinition(namespace NameNamespace, value string) (string, bool) {
	if namespace != NameFunctions {
		return p.Normalize(namespace, value)
	}
	value = TrimSyntaxSpace(value, DefaultSyntaxPolicy())
	switch p.Match(NameVariables) {
	case NameMatchFold:
		if p.CultureSensitive && LegacyFoldAmbiguous(value) {
			return "", false
		}
		if p.CommonFold && CommonFoldAmbiguous(value) {
			return "", false
		}
		if p.OrdinalIgnoreCase {
			return OrdinalIgnoreCaseFold(value), true
		}
		return strings.ToUpper(value), true
	case NameMatchExact:
		return value, true
	default:
		return "", false
	}
}

// CultureAmbiguous reports the ASCII names for which legacy ToUpper can
// produce different keys under cultures such as tr-TR.
func CultureAmbiguous(value string) bool {
	return strings.ContainsRune(value, 'i')
}

func LegacyFoldAmbiguous(value string) bool {
	return CultureAmbiguous(value) || runtimelex.LegacyCaseMappingAmbiguous(value)
}

// CommonFoldAmbiguous reports names whose Unicode fold is not shared by the runtime profiles.
func CommonFoldAmbiguous(value string) bool {
	for _, r := range value {
		if r == 0x0131 || ordinalIgnoreCaseDistinct(r) && unicode.ToUpper(r) != r {
			return true
		}
	}
	return false
}

// OrdinalIgnoreCaseFold matches .NET 10's OrdinalIgnoreCase simple folding.
func OrdinalIgnoreCaseFold(value string) string {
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
	}, value)
}

func ordinalIgnoreCaseDistinct(value rune) bool {
	switch value {
	case 0x017f, 0x1e9e, 0x1fd3, 0x1fe3, 0x2126, 0x212a, 0x212b, 0x3f4, 0xfb06:
		return true
	}
	return value >= 0x16ebb && value <= 0x16ed3
}

func (p NamePolicy) Equal(namespace NameNamespace, left, right string) bool {
	left, leftOK := p.Normalize(namespace, left)
	right, rightOK := p.Normalize(namespace, right)
	return leftOK && rightOK && left == right
}
