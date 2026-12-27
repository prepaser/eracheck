package analysis

import (
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (a *projectAnalyzer) file(source model.SourceFile) {
	if source.SourceSetAmbiguous {
		a.recordUncertainLoaderSource(source)
		return
	}
	a.finishConditionalBranch()
	a.finishFunction()
	a.functionContext.resetFile()
	a.constants = resetConstants(a.constants, a.globalConstants)
	a.stringConstants = resetStringConstants(a.stringConstants, a.globalStringConstantsMap())
	a.scopeUnknown = false
	for _, line := range source.Lines {
		if !line.Analyze || line.Statement == 0 {
			continue
		}
		a.fileLine(source, line)
	}
	a.finishFunction()
}

func (a *projectAnalyzer) fileLine(source model.SourceFile, line model.SourceLine) {
	statement := source.StatementAt(line.Statement)
	at := model.Location{File: source.Path, Line: int(line.Line), Column: 1}
	if line.CFGCommand == model.CFGPPIf && line.ConditionalDepth != 0 && !a.conditionalBranchActive {
		a.conditionalBranchActive = true
		a.conditionalBranchFacts = map[conditionalFactKey]struct{}{}
		a.conditionalScopeSeen = false
		a.conditionalBranchOwner = ""
	}
	a.uncertainLine = line.Ambiguous || line.ConditionalDepth != 0
	if a.scopeUnknown && statement.Kind != model.StatementFunction {
		a.uncertainLine = true
		a.uncertainLocations[at] = true
		if statement.Kind == model.StatementLabel || line.Ambiguous {
			a.possibleLabel(statement, at, line.Ambiguous)
		}
		return
	}
	if a.scopeUnknown && statement.Kind == model.StatementFunction && (!a.uncertainLine || line.FunctionScopeCertain) {
		a.scopeUnknown = false
	}
	record, _ := source.IR.Statement(line.Statement)
	if line.Ambiguous && record.Detail == 0 && statement.Kind == model.StatementDirective &&
		(statement.Command == "#DIM" || statement.Command == "#DIMS") {
		for _, allowFullSpace := range []bool{false, true} {
			declaration := model.ParseDeclarationWithPolicy(statement.Text, model.SyntaxPolicy{AllowFullWidthSpace: allowFullSpace})
			if !declaration.Recognized || declaration.Name == "" {
				continue
			}
			if strings.EqualFold(filepath.Ext(source.Path), ".erh") || declaration.Has(model.DeclarationGlobal) || declaration.Has(model.DeclarationCharaData) {
				a.uncertainLoaderGlobals = append(a.uncertainLoaderGlobals, declaration.Name)
				a.markPossibleUserTables(declaration.Name)
			} else if a.function != "" {
				a.uncertainLoaderLocals = append(a.uncertainLoaderLocals, uncertainLoaderLocal{owner: a.function, name: declaration.Name})
			}
		}
	}
	invalid := record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) != 0
	if invalid {
		if a.deferGlobals && line.Ambiguous && strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			if declaration, ok := readDeclaration(source.IR, record); ok && (declaration.Command == "#DIM" || declaration.Command == "#DIMS") {
				a.markPossibleUserTables(declaration.Name)
				if declaration.Name == "" {
					a.uncertainLoaderOpaque = true
				} else {
					a.uncertainLoaderGlobals = append(a.uncertainLoaderGlobals, declaration.Name)
				}
			}
		}
		a.uncertainLine = true
		if statement.Kind != model.StatementFunction {
			if line.Ambiguous && statement.Kind == model.StatementLabel {
				a.possibleLabel(statement, at, true)
			}
			return
		}
		line.Ambiguous = true
	}
	if a.ignoredFileDirective(source.Path, statement, at) {
		return
	}
	if statement.Kind != model.StatementDirective {
		a.headerOpen = false
	}
	switch statement.Kind {
	case model.StatementFunction:
		if a.uncertainLine && !line.FunctionScopeCertain {
			a.markConditionalScope()
		}
		a.functionHeader(source, line, statement, at)
		if symbols.UncertainFunctionName(line, statement) && line.ConditionalDepth == 0 {
			a.scopeUnknown = true
		}
	case model.StatementLabel:
		if a.uncertainLine {
			a.possibleLabel(statement, at, line.Ambiguous)
		} else {
			a.label(statement, at)
		}
	case model.StatementDirective:
		if a.uncertainLine && (strings.HasPrefix(statement.Command, "#FUNCTION") || symbols.IsEventModifier(statement.Command)) {
			a.markConditionalScope()
		}
		if !a.uncertainLine {
			a.functionDirective(statement, at)
		}
		if a.deferGlobals && a.current == nil && strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			if declaration, ok := readDeclaration(source.IR, record); ok && (declaration.Command == "#DIM" || declaration.Command == "#DIMS") {
				a.queueGlobalDeclaration(source, line, record, statement, at)
				return
			}
		}
		a.declaration(source, line.Statement, record, statement, at, strings.EqualFold(filepath.Ext(source.Path), ".erh"))
		a.expressionReferences(source, line.Statement, record, statement, at)
	case model.StatementCommand:
		a.commandStatement(source, line.Statement, record, statement, at)
	}
	a.assignment(source, line.Statement, record, at)
	detail, _ := source.IR.StatementDetail(record.Detail)
	if !a.uncertainLine {
		a.updateBlock(source.IR, record.Block, statement.Command, detail.Operands, at)
	}
	if line.CFGCommand == model.CFGPPFinal && line.ConditionalDepth == 0 {
		a.finishConditionalBranch()
	}
}

func (a *projectAnalyzer) ignoredFileDirective(path string, statement model.Statement, at model.Location) bool {
	if statement.Kind != model.StatementDirective || !strings.EqualFold(filepath.Ext(path), ".erb") ||
		!strings.HasPrefix(statement.Command, "#") || a.current != nil && a.headerOpen {
		return false
	}
	if a.current == nil && (statement.Command == "#FUNCTION" || statement.Command == functionStringDirective) {
		return false
	}
	a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
		At: at, Code: "ERA042", Message: statement.Command + " is ignored outside a function header",
	})
	return true
}

func (a *projectAnalyzer) commandStatement(source model.SourceFile, statementID model.StatementID, record model.StatementRecord, statement model.Statement, at model.Location) {
	detail, _ := source.IR.StatementDetail(record.Detail)
	if assignment, ok := source.IR.Assignment(detail.Assignment); ok && source.IR.Symbol(assignment.Operator) == "=" {
		stringTarget, known, conditional := a.assignmentType(source.IR, assignment)
		if known && stringTarget {
			a.result.Assignments.Bind(source.IR, statementID, model.AssignmentText)
		} else if conditional {
			a.result.Assignments.Bind(source.IR, statementID, model.AssignmentUncertain)
		}
	}
	candidateStart := len(a.result.Candidates)
	a.checkUnknownCommand(source.IR, record, statement, at)
	if a.current == nil && semanticExecutableCommand(statement) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA037", Message: "executable statement outside a function",
		})
	}
	if statement.Command == "RETURNF" && a.current != nil && !a.uncertainLine {
		a.current.HasReturnF = true
	}
	if statement.Command == "RETURNF" && (a.current == nil || !a.current.Expression && !a.current.Ambiguous) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA027", Message: "RETURNF outside a #FUNCTION or #FUNCTIONS",
		})
	}
	commandChecker := a.newCommandChecker()
	commandInput := check.CommandInput{Source: source, Record: record, Statement: statement, StatementID: statementID, At: at}
	a.applyCheckReport(commandChecker.Check(commandInput))
	runtimeChecks := len(a.result.RuntimeChecks)
	if !detail.OpaqueOperands {
		a.expressionReferences(source, statementID, record, statement, at)
		a.applyCheckReport(a.newSourceChecker().Division(check.SourceInput{
			Source: source, Record: record, StatementID: statementID, At: at, Command: statement.Command,
		}))
	}
	a.checkSourceFacts(source, record, statement, at)
	a.recordEventCall(statement, at)
	a.result.Candidates = append(a.result.Candidates, commandChecker.Context(commandInput,
		statement.Command == "ADDDEFCHARA" && a.current != nil && a.invalidSystemTitleContext(a.current.Name),
	)...)
	if target, ok := source.IR.FormTarget(detail.FormTarget); ok && target.Operation != model.FormOperationNone {
		failedConstruction := false
		for _, result := range a.result.RuntimeChecks[runtimeChecks:] {
			if !result.OnConstruction || result.Suppressed || result.Candidate.Code != "ERA146" {
				continue
			}
			for _, part := range source.IR.FormParts(target.Parts) {
				operand, ok := source.IR.Operand(part.Expression)
				if ok && containedCallSpan(operand.Text, result.ConstructionOperand) {
					failedConstruction = true
					break
				}
			}
		}
		if !failedConstruction && target.Complete && !target.Ambiguous {
			a.formReference(source.IR, statementID, record, statement.Command, target, at)
		}
	} else if statement.Target != "" {
		a.staticReference(source.IR, detail, statement, at)
	}
	a.recordDefaultCharacterEffect(statementID, statement, candidateStart)
}

func (a *projectAnalyzer) recordDefaultCharacterEffect(statement model.StatementID, current model.Statement, candidateStart int) {
	if current.Command != "ADDDEFCHARA" {
		return
	}
	status := model.RuntimeEffectRejected
	if a.current != nil {
		status = model.RuntimeEffectUnknown
		isSystemTitle, known := a.systemTitleFunction(a.current.Name)
		if known {
			status = model.RuntimeEffectRejected
			if isSystemTitle && len(a.result.Candidates) == candidateStart {
				status = model.RuntimeEffectCertified
			}
		}
	}
	a.recordRuntimeEffect(statement, 0, model.RuntimeEffectCharacter, model.RuntimeEffectDefaultCharacter, status, model.ActualOperand{})
}

func (a *projectAnalyzer) systemTitleFunction(name string) (bool, bool) {
	current, currentKnown := a.names.FunctionDefinition(name)
	title, titleKnown := a.names.FunctionDefinition("SYSTEM_TITLE")
	return current == title, currentKnown && titleKnown
}

func (a *projectAnalyzer) invalidSystemTitleContext(name string) bool {
	isSystemTitle, known := a.systemTitleFunction(name)
	return known && !isSystemTitle
}

func (a *projectAnalyzer) recordEventCall(statement model.Statement, at model.Location) {
	if statement.Command != "CALLEVENT" || a.current == nil || a.uncertainLine {
		return
	}
	if a.names.EventFunction(a.current.Name) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA156", Message: "CALLEVENT cannot be used from an event function",
		})
		return
	}
	cursor := model.NewWhitespaceFieldCursor(statement.Operands)
	target, _, _, _ := cursor.Next()
	a.result.EventCalls = append(a.result.EventCalls, model.EventCallReference{At: at, Owner: a.current.Name, Target: target})
}
