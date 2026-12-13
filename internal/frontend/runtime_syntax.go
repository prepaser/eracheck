package frontend

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func requestSyntaxPolicy(request Request) model.SyntaxPolicy {
	markers := model.SourceMarkersNone
	switch request.Engine {
	case "emuera-em":
		markers = model.SourceMarkersModern
	case "emuera-1824":
		markers = model.SourceMarkersLegacy
	case "common":
		markers = model.SourceMarkersCommon
	}
	return model.SyntaxPolicy{
		AllowFullWidthSpace:  request.Runtime.SystemAllowFullSpace != model.TriDisabled,
		CaseSensitive:        request.Runtime.IgnoreCase == model.TriDisabled,
		CommandCaseSensitive: request.Runtime.FunctionCaseSensitive(),
		Markers:              markers,
		Debug:                request.Debug,
	}
}

func syntaxPolicyUncertain(request Request) bool {
	if !request.Runtime.Loaded {
		return false
	}
	return request.syntaxPolicyAmbiguous || request.continuationReplacementAmbiguous
}

func syntaxLinePolicyUncertain(request Request, text string, joined bool) bool {
	if !request.Runtime.Loaded {
		return false
	}
	return request.syntaxPolicyAmbiguous && strings.ContainsRune(text, '\u3000') ||
		request.continuationReplacementAmbiguous && joined
}

func syntaxCasePolicyUncertain(request Request) bool {
	if !request.Runtime.Loaded {
		return false
	}
	return request.Runtime.IgnoreCase == model.TriUnknown ||
		!request.Runtime.FunctionCaseKnown()
}

func macroCasePolicyUncertain(request Request) bool {
	if !request.Runtime.Loaded {
		return false
	}
	return request.Runtime.IgnoreCase == model.TriUnknown
}

func sourceCasePolicyUncertain(line string, statement model.Statement) bool {
	if statement.Kind == model.StatementFunction || statement.Kind == model.StatementLabel {
		return false
	}
	trimmed := model.TrimSyntaxSpace(line, model.DefaultSyntaxPolicy())
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		return false
	}
	if strings.HasPrefix(trimmed, "#") {
		cursor := model.NewWhitespaceFieldCursor(trimmed)
		keyword, _, _, _ := cursor.Next()
		return keyword != strings.ToUpper(keyword)
	}
	first := statement.First
	return first != "" && first != strings.ToUpper(first)
}

func continuationReplacement(request Request) string {
	if request.Runtime == (RuntimeConfig{}) {
		return " "
	}
	if request.continuationReplacementAmbiguous {
		return " "
	}
	if request.Engine == "emuera-1824" {
		return " "
	}
	return strings.ReplaceAll(request.Runtime.ReplaceContinuationBR, "\"", "")
}
