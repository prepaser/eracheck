package frontend

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func formattedExpressionCalls(source string) []expressionCallSyntax {
	return formattedExpressionCallsWithPolicy(source, model.DefaultSyntaxPolicy())
}

func statementCallsWithPolicy(statement model.Statement, policy model.ExpressionPolicy, policyKnown, debug bool, syntaxPolicy model.SyntaxPolicy) []expressionCallSyntax {
	assignment, _ := model.ParseAssignmentParts(statement.Text, syntaxPolicy)
	return statementCallsWithAssignment(statement, policy, policyKnown, debug, syntaxPolicy, assignment)
}

func parseCharacterTemplates(source string) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithPolicies(source, characterTemplateCaseInsensitive, characterTemplateFullSpaceEnabled)
}

func parseCharacterTemplatesWithPolicies(source string, policy characterTemplateCasePolicy, space characterTemplateFullSpacePolicy) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithAliasesAndPolicies(source, policy, space, " ", model.TriEnabled, runtimelex.MarkersNone, false, nil, false)
}

func loadCharacterTemplateFacts(root string, search model.TriState) model.CharacterTemplateFacts {
	facts, _ := loadCharacterTemplateCatalog(root, search)
	return facts
}

func loadReplacePBAND(root, decodeEngine, matchEngine string, enabled model.TriState, encodings ...string) (int, bool) {
	return loadReplacePBANDTracked(root, decodeEngine, matchEngine, enabled, firstEncoding(encodings), nil)
}

func loadCSVFacts(root string, engines ...string) (map[string][]int, map[string]map[string]int, []model.DiagnosticCandidate) {
	return loadCSVFactsWithRename(root, runtimeEngine(engines), true, true)
}

func checkReplaceCSV(root string, add csvIssue, engines ...string) {
	checkReplaceCSVWithReader(root, add, newCSVSourceReader(runtimeEngine(engines)))
}

func loadCSVAliases(root string, sizes map[string][]int, add csvIssue, engines ...string) map[string]map[string]int {
	return loadCSVAliasesWithReader(root, sizes, add, newCSVSourceReader(runtimeEngine(engines)))
}

func renameCSVPath(root string) string {
	return renameCSVPathWithReader(root, nil, nil)
}

func loadVariableSizeRow(out map[string][]int, path string, line int, source string, add csvIssue, engine string) {
	loadVariableSizeRowWithPolicy(out, path, line, source, add, engine, model.TriEnabled)
}

func loadVariableSizes(root string, add csvIssue, engines ...string) map[string][]int {
	return loadVariableSizesWithReader(root, add, newCSVSourceReader(runtimeEngine(engines)))
}

func parseGameBaseDefaultCharacter(source string) (int64, bool) {
	return parseGameBaseDefaultCharacterWithPolicy(source, model.TriEnabled)
}

func parseGameBaseDefaultCharacterWithPolicy(source string, fullSpace model.TriState) (int64, bool) {
	return parseGameBaseDefaultCharacterWithReader(source, &csvSourceReader{fullSpace: fullSpace, replacement: " "})
}

func loadGameBaseDefaultCharacterEvidence(root string, engines ...string) model.GameBaseDefaultCharacterEvidence {
	return loadGameBaseDefaultCharacterEvidenceWithReader(root, newCSVSourceReader(runtimeEngine(engines), encodingOption(engines)), nil, engines...)
}

func readDecodedFile(path string, engines ...string) (string, error) {
	text, _, err := readDecodedFileDetailed(path, engines...)
	return text, err
}

func loadLazyManifest(root string, functionMatches ...model.NameMatch) model.LazyManifest {
	return loadLazyManifestWithEngine(root, "", functionMatches...)
}

func preprocessProject(project model.Project, request Request, candidates []model.DiagnosticCandidate) (model.Project, []model.DiagnosticCandidate) {
	project, candidates, _ = preprocessProjectWithSuppressions(project, request, candidates)
	return project, candidates
}

func malformedFormattedSyntax(source string) bool {
	return malformedFormattedSyntaxWithCommand(source, model.ParseStatement(source).Command)
}
