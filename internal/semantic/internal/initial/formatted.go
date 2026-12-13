package initial

import "github.com/prepaser/eracheck/internal/model"

func formattedBody(reader interface{ Symbol(model.SymbolID) string }, node model.ExprNode, policy model.NamePolicy) (model.FormattedBody, bool) {
	source := node.FormattedSource()
	if source == 0 {
		return model.FormattedBody{}, false
	}
	body := model.ParseFormattedBody(reader.Symbol(source), policy)
	return body, body.Complete
}

func (e *Engine) mergeFormattedTripleState(state constructionForm, body model.FormattedBody) constructionForm {
	if !body.Triple || e.loaderIgnoreTripleSymbol == model.TriEnabled {
		return state
	}
	if e.loaderIgnoreTripleSymbol == model.TriDisabled {
		return mergeConstructionForms(state, constructionDynamic)
	}
	if state == constructionDynamic || state == constructionFault {
		return state
	}
	return constructionUnknown
}

func invalidNumericWidth(part model.FormattedPart, value, width constructionTerm) bool {
	return part.Numeric && part.Width != "" && value.form == constructionSingle && value.typeOf == constructionNumber && width.form == constructionSingle && width.typeOf == constructionNumber && width.known && int32(width.value) < 0
}

func FormattedExpressions(source string, policy model.NamePolicy) ([]string, bool) {
	body := model.ParseFormattedBody(source, policy)
	expressions := make([]string, 0, len(body.Parts)*2)
	for _, part := range body.Parts {
		expressions = append(expressions, part.Value)
		if part.Width != "" {
			expressions = append(expressions, part.Width)
		}
	}
	return expressions, body.Complete
}
