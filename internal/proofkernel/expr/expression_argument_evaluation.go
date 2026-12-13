package expr

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func authenticatedSPCharacters(c ExprCertificate) (bool, bool) {
	authority, ok := c.EvaluationSources.(interface{ CertificateSPCharactersContext() (bool, bool, string) })
	if !ok {
		return false, false
	}
	enabled, known, digest := authority.CertificateSPCharactersContext()
	return enabled, known && digest != "" && digest == c.ArrayCatalogDigest
}

func runtimeEvaluatedBuiltinArguments(node ExprNode, args []uint32) []uint32 {
	if node.Provenance == BuiltinProvenance && len(args) >= 2 {
		switch node.Symbol {
		case "ERDNAME", "GETNUM":
			return args[1:]
		}
	}
	return args
}

func expressionArgumentEvaluation(c ExprCertificate, node ExprNode, args []uint32, index int) ArgumentEvaluation {
	context := ArgumentEvaluationContext{Profile: c.Profile, Eager: 1}
	if c.Profile == EngineCommon && (node.Symbol == "SAVETEXT" || node.Symbol == "LOADTEXT") {
		file := 0
		if node.Symbol == "SAVETEXT" {
			file = 1
		}
		for _, id := range args[min(file+1, len(args)):] {
			context.UnstableOrder = context.UnstableOrder || expressionContainsStatefulCall(c, id, map[uint32]bool{})
		}
	}
	context.SPCharacters = func() (bool, bool) { return authenticatedSPCharacters(c) }
	metadataReference := (node.Symbol == "ERDNAME" || node.Symbol == "GETNUM") && int(node.Count) == len(args)+1
	argumentCount := len(args)
	if metadataReference {
		argumentCount++
	}
	order := BuiltinArgumentOrderForProfile(node.Symbol, argumentCount, c.Profile)
	if order == nil {
		order = make([]int, argumentCount)
		for index := range order {
			order[index] = index
		}
	}
	compactIndex := func(sourceIndex int) int {
		if metadataReference {
			return sourceIndex - 1
		}
		return sourceIndex
	}
	context.ValueAt = func(index int) (Value, bool) {
		if node.Symbol == "ARRAYMSORTEX" && index == 3 && index < len(args) && literalZeroExpression(c, args[index], make([]bool, len(c.Nodes))) {
			return verifyRoot(c, args[index])
		}
		sourceIndex := index
		if metadataReference {
			sourceIndex++
		}
		for _, earlier := range order {
			if earlier == sourceIndex {
				break
			}
			compact := compactIndex(earlier)
			if compact >= 0 && compact < len(args) && expressionContainsStatefulCall(c, args[compact], map[uint32]bool{}) {
				return Unknown(), false
			}
		}
		if index < 0 || index >= len(args) || expressionContainsStatefulCall(c, args[index], map[uint32]bool{}) {
			return Unknown(), false
		}
		return verifyRoot(c, args[index])
	}
	context.ResourcePresent = func(family string, value Value) (bool, bool) {
		if family == "xml" && value.Kind == StringValue && !strings.HasSuffix(node.Symbol, "_BYNAME") {
			validity := xmlproof.XMLDocumentValidity(value.Text)
			return validity == xmlproof.XMLLiteralValid, validity != xmlproof.XMLLiteralUnknown
		}
		key, known := resourceStateResultFactKey(family, value, c.Profile)
		if !known {
			return false, false
		}
		state, known := resourceCallStateAttachedValue(c, key)
		return state == Constant(1), known
	}
	context.KindAt = func(index int) (ValueKind, bool) {
		if index < 0 || index >= len(args) {
			return UnknownValue, false
		}
		return zeroDivisionActualKind(c, args[index])
	}
	context.ColumnPresent = func() (bool, bool) {
		for id := range c.DataTableColumns {
			if int(id) < len(c.Nodes) && c.Nodes[id] == node {
				return DataTableColumnPresence(c, id)
			}
		}
		return false, false
	}
	evaluationIndex, evaluationCount := index, len(args)
	if metadataReference {
		evaluationIndex++
		evaluationCount++
	}
	return BuiltinArgumentEvaluation(node.Symbol, evaluationIndex, evaluationCount, context)
}

func expressionConditionalArguments(c ExprCertificate, node ExprNode, args []uint32, possible bool) []uint32 {
	metadataReference := (node.Symbol == "ERDNAME" || node.Symbol == "GETNUM") && int(node.Count) == len(args)+1
	argumentCount := len(args)
	if metadataReference {
		argumentCount++
	}
	order := BuiltinArgumentOrderForProfile(node.Symbol, argumentCount, c.Profile)
	if order == nil {
		order = make([]int, argumentCount)
		for index := range order {
			order[index] = index
		}
	}
	compactIndex := func(sourceIndex int) int {
		if metadataReference {
			return sourceIndex - 1
		}
		return sourceIndex
	}
	selected := make([]uint32, 0, len(args))
	for _, sourceIndex := range order {
		index := compactIndex(sourceIndex)
		if index < 0 || index >= len(args) {
			continue
		}
		mode := expressionArgumentEvaluation(c, node, args, index)
		if mode == ArgumentMustEvaluate || possible && mode == ArgumentMayEvaluate {
			selected = append(selected, args[index])
		}
	}
	return selected
}
