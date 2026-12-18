package model

import (
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type FormattedPart struct {
	Value   string
	Width   string
	Numeric bool
}

type FormattedBody struct {
	Parts    []FormattedPart
	Triple   bool
	Complete bool
	Invalid  bool
}

func ParseFormattedBody(source string, policy NamePolicy) FormattedBody {
	result := FormattedBody{Complete: true}
	valid := runtimelex.WalkForm(source, func(fragment runtimelex.FormPart) bool {
		result.addFragment(fragment, policy)
		return true
	})
	result.Complete = result.Complete && valid
	return result
}

// Both branches are constructed even when only one is evaluated.
func (result *FormattedBody) addFragment(fragment runtimelex.FormPart, policy NamePolicy) {
	switch fragment.Kind {
	case runtimelex.FormTriple:
		result.Triple = true
	case runtimelex.FormConditional:
		result.Complete = false
		for _, branch := range [][]runtimelex.FormPart{fragment.Choice.Yes, fragment.Choice.No} {
			for _, child := range branch {
				result.addFragment(child, policy)
			}
		}
	case runtimelex.FormNumeric, runtimelex.FormString:
		part, complete, invalid := ParseFormattedPart(fragment.Text, fragment.Kind == runtimelex.FormNumeric, policy)
		result.Complete = result.Complete && complete
		result.Invalid = result.Invalid || invalid
		result.Parts = append(result.Parts, part)
	}
}

func ParseFormattedPart(source string, numeric bool, policy NamePolicy) (part FormattedPart, complete, invalid bool) {
	part.Numeric = numeric
	cursor := NewTopLevelCursor(source)
	for field := 0; ; field++ {
		item, _, _, ok := cursor.Next()
		if !ok {
			return part, complete, invalid
		}
		item = strings.TrimSpace(item)
		switch field {
		case 0:
			part.Value = item
			complete = item != ""
		case 1:
			part.Width = item
		case 2:
			if item == "" || item == "LEFT" || item == "RIGHT" {
				continue
			}
			switch policy.Match(NameVariables) {
			case NameMatchFold:
				if name := OrdinalIgnoreCaseFold(item); name == "LEFT" || name == "RIGHT" {
					continue
				}
				complete, invalid = false, true
			case NameMatchExact:
				complete, invalid = false, true
			default:
				complete = false
			}
		default:
			return part, false, true
		}
	}
}
