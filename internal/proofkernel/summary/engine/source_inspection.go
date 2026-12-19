package engine

import (
	"crypto/sha256"
	"fmt"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func summaryFunctionFromInspection(snapshot source.FunctionSnapshot) SummaryFunction {
	header := snapshot.Header()
	name, parameters, ok := summarySignatureHeader(header.Text)
	if !ok || name == "" {
		return SummaryFunction{}
	}
	policy := snapshot.Policy()
	function := SummaryFunction{
		Name: header.Name, NamePolicy: policy,
		DefinitionIdentity: fmt.Sprintf("%s:%d", header.File, header.Line),
		Header:             header.Text, Parameters: summarySignatureParameters(parameters, policy),
		ParameterTargets:  summarySignatureTargets(parameters, policy),
		DefinitionEndLine: int(header.EndLine),
	}
	lines := snapshot.CatalogBody()
	if len(lines) == 0 {
		return SummaryFunction{}
	}
	function.SourceLines = make([]source.FunctionLine, 0, len(lines)-1)
	for index, line := range lines[1:] {
		digest := sha256.Sum256([]byte(line.Text))
		function.SourceLines = append(function.SourceLines, source.FunctionLine{
			ID: line.ID, Index: index, Identity: fmt.Sprintf("%s:%d", header.File, line.Line),
			EndLine: int(line.EndLine), Source: line.Text, SHA256: fmt.Sprintf("%x", digest),
			Active: line.Active, Ambiguous: line.Ambiguous || line.ConditionalDepth != 0,
		})
		function.DefinitionEndLine = max(function.DefinitionEndLine, int(line.EndLine))
	}
	function.SourceLineCount = len(function.SourceLines)
	return function
}
