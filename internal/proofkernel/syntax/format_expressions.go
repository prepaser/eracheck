package syntax

import (
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

// FormatFragment distinguishes string interpolation from numeric expressions
// whose source may itself contain a remainder operator.
type FormatFragment struct {
	Source string
	String bool
}

func GuardedSafeFormatExpressions(source string) ([]string, bool) {
	var expressions []string
	ok := walkFormatFragments(source, func(fragment FormatFragment) bool {
		if !fragment.String {
			expressions = append(expressions, fragment.Source)
			return true
		}
		parts, ok := SplitTopLevel(fragment.Source)
		if !ok || len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				return false
			}
			expressions = append(expressions, part)
		}
		return true
	})
	if !ok {
		return nil, false
	}
	return expressions, true
}

func GuardedFormatFragments(source string) ([]FormatFragment, bool) {
	var parts []FormatFragment
	ok := walkFormatFragments(source, func(fragment FormatFragment) bool {
		parts = append(parts, fragment)
		return true
	})
	if !ok {
		return nil, false
	}
	return parts, true
}

func walkFormatFragments(source string, visit func(FormatFragment) bool) bool {
	return runtimelex.WalkForm(source, func(part runtimelex.FormPart) bool {
		switch part.Kind {
		case runtimelex.FormLiteral:
			return true
		case runtimelex.FormNumeric, runtimelex.FormString:
			fragment := strings.TrimSpace(part.Text)
			return fragment != "" && visit(FormatFragment{Source: fragment, String: part.Kind == runtimelex.FormString})
		default:
			return false
		}
	})
}
