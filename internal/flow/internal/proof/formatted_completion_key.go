package proof

import "github.com/prepaser/eracheck/internal/model"

type formattedCompletionKey struct {
	source     string
	field      model.FormattedPart
	normalized bool
}

func completionKey(source string) formattedCompletionKey {
	body := model.ParseFormattedBody(source, model.NamePolicy{})
	if body.Complete && !body.Invalid && !body.Triple && len(body.Parts) == 1 {
		return formattedCompletionKey{field: body.Parts[0], normalized: true}
	}
	return formattedCompletionKey{source: source}
}
