package frontend

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type preprocessCounts struct {
	runtime, preprocessing int
}

func preprocessSource(source model.SourceFile, text string, macros map[string]string, unknownMacros map[string]bool, builder *model.IRBuilder, request Request, suppressed []model.SuppressionAuditRecord, macroTokens map[string][]macroAtom, counts ...*preprocessCounts) ([]model.SourceLine, []model.FunctionRange, map[string]map[string]bool, []model.DiagnosticCandidate, []model.SuppressionAuditRecord, []model.GuardRegion) {
	p := sourcePreprocessor{
		source: source, macros: macros, unknownMacros: unknownMacros, builder: builder, request: request,
		definedMacros:   request.definedMacros,
		macroTokens:     macroTokens,
		callExpressions: model.NewExprStore(),
		erb:             strings.EqualFold(filepath.Ext(source.Path), ".erb"),
		erh:             strings.EqualFold(filepath.Ext(source.Path), ".erh"),
		lines:           make([]model.SourceLine, 0, strings.Count(text, "\n")+1), structure: newStructureBuilder(builder),
		markerAmbiguous: model.SourceHasAmbiguousMarkers(text, requestSyntaxPolicy(request)),
	}
	if source.Encoding == string(CP932) || source.Encoding == string(CP949) {
		message := "source decoded as " + source.Encoding
		if len(source.PossibleEncodings) > 1 {
			message = "legacy encoding is ambiguous (" + strings.Join(source.PossibleEncodings, " or ") + ")"
		}
		p.add(model.Location{File: source.Path, Line: 1, Column: 1}, "ERA002", message)
	}
	cursor := NewLineCursor(text)
	original := text == source.Text
	policy := requestSyntaxPolicy(request)
	continuationIssue := func(line int, message string) {
		p.add(model.Location{File: source.Path, Line: line, Column: 1}, "ERA159", message)
	}
	for {
		raw, line, offset, length, ok := cursor.NextSpan()
		if !ok {
			break
		}
		src := model.LogicalLine{Text: raw, Line: uint32(line), EndLine: uint32(line)}
		p.syntaxLineAmbiguous = syntaxLinePolicyUncertain(request, raw, false)
		if original {
			src.TextRef = model.TextRef{Store: uint32(source.ID), Offset: offset, Length: length}
		}
		if normalized, _, changed := model.NormalizeLeadingSourceMarkers(src.Text, policy); changed {
			src.Text, src.TextRef = normalized, model.TextRef{}
		}
		if p.conditions.Current() != model.TriDisabled && !p.skips.Active() {
			trimmed := continuationLineStart(src.Text, policy)
			switch {
			case strings.HasPrefix(trimmed, "}"):
				continuationIssue(line, "unexpected line-continuation terminator")
				continue
			case strings.HasPrefix(trimmed, "{"):
				if strings.TrimSpace(raw) != "{" {
					continuationIssue(line, "line-continuation starter cannot have trailing text")
					continue
				}
				joined, end, closed, malformed := consumeContinuation(&cursor, line, continuationReplacement(request), policy, continuationIssue)
				if !closed {
					continuationIssue(line, "unclosed line-continuation block")
				}
				joined, _, _ = model.NormalizeLeadingSourceMarkers(joined, policy)
				if malformed {
					p.lines = append(p.lines, model.SourceLine{Line: src.Line, EndLine: uint32(end), SIFBreak: true})
					continue
				}
				src.Text, src.EndLine, src.TextRef = joined, uint32(end), model.TextRef{}
			}
		}
		p.consume(src)
	}
	if !p.sourceAmbiguous() && !p.syntaxFileAmbiguous {
		p.candidates = append(p.candidates, p.conditions.Finish(source.Path)...)
		p.candidates = append(p.candidates, p.skips.Finish()...)
	}
	view := source
	view.IR = builder.Reader()
	view.Targets = collectSourceGotoTargets(view, p.lines, policy)
	p.candidates = append(p.candidates, checkSIFStructure(view, p.lines, view.IR)...)
	if len(counts) != 0 && counts[0] != nil {
		*counts[0] = p.counts
	}
	view.Lines, view.Functions = p.lines, p.structure.finish()
	markUncertainStructure(view)
	return p.lines, view.Functions, view.Targets, p.candidates, append(suppressed, p.suppressed...), p.guardRegions
}

type sourcePreprocessor struct {
	macroCurrent             map[string]macroAssignmentType
	source                   model.SourceFile
	macros                   map[string]string
	unknownMacros            map[string]bool
	macroTokens              map[string][]macroAtom
	macroBranches            []macroConditional
	macroJoinInitialized     bool
	macroJoinDirty           map[string]bool
	builder                  *model.IRBuilder
	request                  Request
	erb, erh                 bool
	conditions               ConditionalState
	skips                    SkipState
	lines                    []model.SourceLine
	candidates               []model.DiagnosticCandidate
	suppressed               []model.SuppressionAuditRecord
	sourceHash               string
	structure                *structureBuilder
	callExpressions          model.ExprStore
	ambiguousMacro           bool
	macroOnly                bool
	definedMacros            map[string]bool
	ambiguousDefines         map[string]bool
	uncertainCache           macroUncertaintyCache
	markerAmbiguous          bool
	decodeLineAmbiguous      bool
	conditionalFlowUncertain bool
	barrierOpen              uint32
	regionGuards             map[uint32]model.SourceGuard
	guardRegions             []model.GuardRegion
	guardRows                []model.GuardRow
	guardRowsHeader          uint32
	guardGroups              map[model.SourceGuard]uint32
	caseAmbiguous            bool
	syntaxLineAmbiguous      bool
	syntaxFileAmbiguous      bool
	counts                   preprocessCounts
	renameLineAmbiguous      bool
	renameScopeAmbiguous     bool
	renameBlockAmbiguous     bool
}

func (p *sourcePreprocessor) sourceAmbiguous() bool {
	return p.source.DecodingAmbiguous || p.source.SourceSetAmbiguous || p.markerAmbiguous || p.decodeLineAmbiguous
}

func (p *sourcePreprocessor) add(at model.Location, code, message string) {
	if p.sourceAmbiguous() || p.caseAmbiguous || p.renameLineAmbiguous || p.conditions.Current() == model.TriUnknown || p.syntaxLineAmbiguous {
		return
	}
	p.candidates = append(p.candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
}

// Assignment offsets belong to one revision of a logical line.
type lineAssignment struct {
	text   string
	policy model.SyntaxPolicy
	parts  model.AssignmentParts
}

func (a *lineAssignment) scan(text string, policy model.SyntaxPolicy) model.AssignmentParts {
	if text != a.text || policy != a.policy {
		a.text, a.policy = text, policy
		a.parts, _ = model.ParseAssignmentParts(text, policy)
	}
	return a.parts
}

func (p *sourcePreprocessor) consume(src model.LogicalLine) {
	p.decodeLineAmbiguous = p.source.DecodingUncertainLines[src.Line]
	defer func() { p.decodeLineAmbiguous = false }()
	at := model.Location{File: p.source.Path, Line: int(src.Line), Column: 1}
	policy := requestSyntaxPolicy(p.request)
	statement := model.ParseStatementWithPolicy(src.Text, policy)
	if statement.Kind == model.StatementFunction && p.conditions.Current() == model.TriEnabled {
		p.macroCurrent = nil
	}
	var assignment lineAssignment
	p.syntaxLineAmbiguous = p.syntaxUncertainForStatement(src, src.Text, statement, &assignment)
	p.syntaxFileAmbiguous = p.syntaxFileAmbiguous || p.syntaxLineAmbiguous
	if statement.Kind == model.StatementFunction && p.conditions.AmbiguousDepth() == 0 {
		p.conditionalFlowUncertain = false
		p.barrierOpen = 0
	}
	p.ambiguousMacro = p.sourceAmbiguous()
	uncertainFunctionName := p.decodeLineAmbiguous && statement.Kind == model.StatementFunction || p.syntaxUncertainFunctionName(src, src.Text, statement)
	line := statement.Text
	renameDirect := p.request.renameAmbiguous && sourceHasRenameTokens(src.Text)
	if renameDirect {
		if replacement := p.request.renameLabelLines[p.source.Path][src.Line]; replacement != "" {
			statement = model.ParseStatementWithPolicy(replacement, policy)
			line = statement.Text
		}
	}
	renameUncertain := renameDirect || p.renameScopeAmbiguous || p.renameBlockAmbiguous || renameTargetUncertain(p.request, statement)
	if statement.Kind == model.StatementFunction {
		renameUncertain = renameDirect
	} else if renameDirect && (statement.Command == "" || sourceHasRenameTokens(statement.Command)) {
		p.renameBlockAmbiguous = true
	}
	p.renameLineAmbiguous = renameUncertain
	p.caseAmbiguous = syntaxCasePolicyUncertain(p.request) && sourceCasePolicyUncertain(line, statement) || renameUncertain
	preprocessingBefore := p.markerAmbiguous || p.renameLineAmbiguous || p.conditionalFlowUncertain || p.conditions.AmbiguousDepth() != 0
	defer func() {
		p.caseAmbiguous = false
		p.renameLineAmbiguous = false
	}()
	defer func() {
		if p.syntaxLineAmbiguous || syntaxCasePolicyUncertain(p.request) && sourceCasePolicyUncertain(line, statement) {
			p.counts.runtime++
		}
		if preprocessingBefore || p.markerAmbiguous || p.renameLineAmbiguous || p.conditionalFlowUncertain || p.conditions.AmbiguousDepth() != 0 || p.ambiguousMacro && !p.sourceAmbiguous() {
			p.counts.preprocessing++
		}
	}()
	if line == "" {
		return
	}
	directive := statement.Command
	preprocessorApplied := false
	if strings.HasPrefix(model.TrimSyntaxSpace(line, policy), "[") && !strings.HasPrefix(model.TrimSyntaxSpace(line, policy), "[[") {
		validation := ValidatePreprocessorDirectiveDetailed(src.Text, statement, policy)
		boundary := validation.Apply && skipBoundary(validation.Source, validation.Statement.Command)
		normalizedDirective := NormalizeConditionalDirectiveWithPolicy(statement, policy).Command
		conditional := conditionalBoundary(normalizedDirective)
		skipDirective := normalizedDirective == "SKIPSTART" || normalizedDirective == "SKIPEND"
		active := p.skips.Active()
		if !active || boundary || (!p.erh && (conditional || skipDirective)) {
			if validation.Code != "" {
				p.add(at, validation.Code, validation.Message)
			}
			if !validation.Apply && !active {
				line := model.SourceLine{Line: src.Line, EndLine: src.EndLine, SIFBreak: true}
				if validation.Code == "ERA041" && src.Line == src.EndLine && !p.sourceAmbiguous() && !p.renameLineAmbiguous && !p.caseAmbiguous && !strings.Contains(src.Text, "[[") {
					line.TextRef = p.builder.OwnedText(src.Text)
				}
				p.lines = append(p.lines, line)
				return
			}
			if validation.Apply {
				preprocessorApplied = true
				line, statement = validation.Source, validation.Statement
				directive = statement.Command
			}
			if active && !validation.Apply && skipDirective {
				directive = ""
			}
		}
	}
	caseAmbiguous := syntaxCasePolicyUncertain(p.request) && sourceCasePolicyUncertain(line, statement) || p.renameLineAmbiguous
	conditionalDirective := NormalizeConditionalDirectiveWithPolicy(statement, policy).Command
	if p.erb && preprocessorApplied && p.skips.Active() && conditionalSourceBoundary(line, conditionalDirective) && p.skips.AllowsConditional(conditionalDirective, p.conditions.Depth()) {
		p.updateConditional(line, conditionalDirective, at)
	}
	skipAmbiguous := p.sourceAmbiguous() || p.syntaxLineAmbiguous || caseAmbiguous || p.conditions.Current() == model.TriUnknown
	skipDirective := directive
	if preprocessorApplied && conditionalSourceBoundary(line, conditionalDirective) {
		skipDirective = conditionalDirective
	} else if p.skips.Active() && conditionalSourceBoundary(line, conditionalDirective) {
		skipDirective = ""
	}
	skipDepth := p.conditions.Depth()
	if preprocessorApplied && (skipDirective == "SKIPSTART" || skipDirective == "SKIPEND") {
		p.markNestedConditionalEffect()
	}
	if preprocessorApplied && skipDirective == "SKIPEND" && !p.skips.Active() && len(p.conditions.matches) > 0 {
		p.conditions.matches = p.conditions.matches[:len(p.conditions.matches)-1]
	}
	if p.skips.Active() {
		block := &p.skips.blocks[len(p.skips.blocks)-1]
		skipDepth = block.conditionalDepth
		if preprocessorApplied && skipDirective == "SKIPEND" && len(block.matches) > 0 &&
			block.matches[len(block.matches)-1] != "SKIPEND" && len(p.conditions.matches) > skipDepth {
			p.conditions.matches = p.conditions.matches[:len(p.conditions.matches)-1]
		}
	}
	skip, issues := p.skips.ConsumeWithSyntax(line, skipDirective, at, skipAmbiguous, p.conditions.Depth())
	if skip && !p.skips.Active() && p.conditions.Depth() > skipDepth {
		p.conditions.matches = p.conditions.matches[:min(skipDepth, len(p.conditions.matches))]
		for index := skipDepth; index < len(p.conditions.frames); index++ {
			p.conditions.frames[index].current = model.TriDisabled
		}
	}
	if !skipAmbiguous {
		p.candidates = append(p.candidates, issues...)
	}
	if p.erh {
		if code, message := SharpDirectiveErrorWithPolicy(line, directive, p.erb, p.erh, policy); code != "" {
			p.add(at, code, message)
			return
		}
	}
	if skip {
		if p.macroOnly {
			p.lines = append(p.lines, model.SourceLine{Line: src.Line, EndLine: src.EndLine, Analyze: false})
			return
		}
		if !skipBoundary(line, directive) {
			p.recordSuppressedSharp(line, directive, at)
		}
		p.emitSkipped(src, statement, line, at, caseAmbiguous)
		return
	}
	if p.conditions.Inactive(p.request.Defines) && !conditionalSourceBoundary(line, NormalizeConditionalDirectiveWithPolicy(statement, policy).Command) {
		if p.macroOnly {
			p.lines = append(p.lines, model.SourceLine{Line: src.Line, EndLine: src.EndLine, Analyze: false})
			return
		}
		p.emit(src, statement, assignment.scan(statement.Text, policy), line, at, false, false)
		return
	}
	if !conditionalSourceBoundary(line, conditionalDirective) {
		p.markNestedConditionalEffect()
	}
	if statement.Kind == model.StatementFunction && p.conditions.Current() != model.TriUnknown {
		p.renameScopeAmbiguous = renameDirect
		p.renameBlockAmbiguous = false
	}
	if code, message := SharpDirectiveErrorWithPolicy(line, directive, p.erb, p.erh, policy); code != "" {
		p.add(at, code, message)
		return
	}
	if code, message := SharpDirectiveTrailingWarningWithPolicy(line, directive, p.erb, p.erh, policy); code != "" {
		p.add(at, code, message)
	}
	if directive == "#DEFINE" {
		p.define(line, at)
		if p.macroOnly {
			p.lines = append(p.lines, model.SourceLine{Line: src.Line, EndLine: src.EndLine, Analyze: true})
		}
		return
	}
	if p.macroOnly {
		statement = NormalizeConditionalDirectiveWithPolicy(statement, policy)
		directive = statement.Command
		p.caseAmbiguous = syntaxCasePolicyUncertain(p.request) && sourceCasePolicyUncertain(line, statement)
		p.updateConditional(line, directive, at)
		p.caseAmbiguous = false
		p.lines = append(p.lines, model.SourceLine{Line: src.Line, EndLine: src.EndLine, Analyze: p.conditions.Current() != model.TriDisabled})
		return
	}
	expressionPolicy, policyKnown := p.request.ExpressionPolicies[directive]
	macroContext := MacroExpansionContext{
		assignment: &assignment,
		tokenCache: p.macroTokens,
		Statement:  statement, Policy: expressionPolicy, PolicyKnown: policyKnown,
		Debug: p.request.Debug, OrdinalIgnoreCase: requestUsesOrdinalIgnoreCase(p.request), CommonFold: requestUsesCommonFold(p.request),
		ExpandDeclarationNames: p.erb,
		SyntaxPolicy:           policy, SyntaxPolicyKnown: !p.syntaxLineAmbiguous && !caseAmbiguous,
	}
	parts := assignment.scan(line, policy)
	targetType := p.assignmentType(line, parts)
	macroContext.StringAssignment = targetType == macroString
	if !p.erh && !p.ambiguousMacro && len(p.unknownMacros) != 0 {
		markers := p.uncertainMacroMarkers(policy)
		_, _, ambiguous := ExpandStatementMacros(line, markers, macroContext)
		p.ambiguousMacro = ambiguous
		if p.ambiguousMacro {
			known := make(map[string]string, len(p.macros))
			for name, value := range p.macros {
				if _, uncertain := markers[name]; !uncertain {
					known[name] = value
				}
			}
			knownLine, _, _ := ExpandStatementMacros(line, known, macroContext)
			macroContext.Statement = model.ParseStatementWithPolicy(knownLine, policy)
			uncertainLine, _, _ := ExpandStatementMacros(knownLine, markers, macroContext)
			if statement.Kind == model.StatementFunction {
				knownName := model.ParseStatementWithPolicy(knownLine, policy).Name
				uncertainFunctionName = uncertainFunctionName || model.ParseStatementWithPolicy(uncertainLine, policy).Name != knownName
			}
			line = uncertainLine
		}
	}
	var cyclic, expanded bool
	if targetType == macroUncertain && !p.ambiguousMacro && len(p.macros) != 0 {
		a, _, _ := ExpandStatementMacros(line, p.macros, macroContext)
		macroContext.StringAssignment = true
		b, _, _ := ExpandStatementMacros(line, p.macros, macroContext)
		if a != b {
			p.ambiguousMacro = true
		}
		macroContext.StringAssignment = false
	}
	if !p.erh {
		if !p.ambiguousMacro {
			line, cyclic, expanded = ExpandStatementMacros(line, p.macros, macroContext)
		} else {
			expanded = true
		}
	}
	if cyclic {
		p.add(at, "ERA144", "#DEFINE expansion did not stabilize")
		// Keep the source row for recovery, but prevent the partial expansion
		// from becoming a semantic or proof fact.
		p.ambiguousMacro = true
	}
	if expanded {
		statement = model.ParseStatementWithPolicy(line, policy)
	}
	parts = assignment.scan(statement.Text, policy)
	if !p.erh && p.request.macroTypes != nil && (statement.Command == "#DIM" || statement.Command == "#DIMS") && p.conditions.Current() == model.TriEnabled && p.conditions.AmbiguousDepth() == 0 && !p.ambiguousMacro {
		p.recordLocalType(statement, policy)
	}
	p.syntaxLineAmbiguous = p.syntaxLineAmbiguous || p.syntaxUncertainForStatement(src, line, statement, &assignment)
	p.syntaxFileAmbiguous = p.syntaxFileAmbiguous || p.syntaxLineAmbiguous
	uncertainFunctionName = uncertainFunctionName || p.syntaxUncertainFunctionName(src, line, statement)
	syntaxInvalid := p.checkSyntax(statement, parts, at) || cyclic
	if code, message := PreprocessorErrorWithPolicy(line, statement, policy); code != "" {
		p.add(at, code, message)
		p.lines = append(p.lines, model.SourceLine{Line: src.Line, EndLine: src.EndLine, SIFBreak: true})
		return
	}
	p.emit(src, statement, parts, line, at, expanded, syntaxInvalid)
	if statement.Kind == model.StatementFunction && uncertainFunctionName {
		p.lines[len(p.lines)-1].FunctionNameAmbiguous = true
	}
	if statement.Kind == model.StatementFunction {
		invalid := model.ParseFunctionHeaderWithNamePolicy(statement.Text, model.NamePolicyForRuntime(p.request.Runtime)).Error != ""
		if (p.ambiguousMacro || syntaxInvalid || invalid) && !uncertainFunctionName && !p.sourceAmbiguous() && !p.syntaxLineAmbiguous && !p.renameLineAmbiguous && p.conditions.Current() != model.TriUnknown {
			p.lines[len(p.lines)-1].FunctionScopeCertain = true
		}
	}
}

func (p *sourcePreprocessor) syntaxUncertainForStatement(src model.LogicalLine, text string, statement model.Statement, assignment *lineAssignment) bool {
	if !p.request.Runtime.Loaded {
		return false
	}
	if p.request.syntaxPolicyAmbiguous && strings.ContainsRune(text, '\u3000') {
		policy := requestSyntaxPolicy(p.request)
		policy.AllowFullWidthSpace = false
		alternate := model.ParseStatementWithPolicy(text, policy)
		if alternate.Kind != statement.Kind || alternate.Command != statement.Command || alternate.Name != statement.Name ||
			alternate.Target != statement.Target || alternate.Operands != statement.Operands {
			return true
		}
	}
	if p.request.syntaxPolicyAmbiguous && expressionSyntaxCommand(statement.Command) {
		if _, known := p.request.ExpressionPolicies[statement.Command]; !known && containsUnallowedFullWidthSpace(statement.Text) {
			return true
		}
	}
	policy := requestSyntaxPolicy(p.request)
	return p.request.continuationReplacementAmbiguous && src.EndLine > src.Line ||
		p.request.syntaxPolicyAmbiguous && p.unallowedFullWidthSpace(statement, assignment.scan(statement.Text, policy), policy)
}

func (p *sourcePreprocessor) syntaxUncertainFunctionName(src model.LogicalLine, text string, statement model.Statement) bool {
	if !p.syntaxLineAmbiguous || statement.Kind != model.StatementFunction {
		return false
	}
	if p.request.continuationReplacementAmbiguous && src.EndLine > src.Line {
		return true
	}
	policy := requestSyntaxPolicy(p.request)
	policy.AllowFullWidthSpace = false
	alternate := model.ParseStatementWithPolicy(text, policy)
	return alternate.Kind != model.StatementFunction || alternate.Name != statement.Name
}

func (p *sourcePreprocessor) recordSuppressedSharp(line, directive string, at model.Location) {
	code, _ := SharpDirectiveErrorWithPolicy(line, directive, p.erb, p.erh, requestSyntaxPolicy(p.request))
	if code != "ERA043" && code != "ERA044" {
		return
	}
	start, ok := p.skips.Start()
	if !ok {
		return
	}
	trimmed := model.TrimSyntaxSpace(line, requestSyntaxPolicy(p.request))
	shape := directive
	if shape == "" {
		shape = "malformed-sharp-directive"
	} else if !strings.HasPrefix(trimmed, "#") {
		shape = "non-sharp-erh-line"
	}
	p.suppressed = append(p.suppressed, model.SuppressionAuditRecord{
		File: at.File, Line: at.Line, Column: at.Column, Code: code,
		Reason: "skip-region", ContextLine: start.Line, Shape: shape,
		SourceIdentity: p.source.Path, SourceSHA256: p.sourceDigest(),
	})
}

func (p *sourcePreprocessor) sourceDigest() string {
	if p.sourceHash == "" {
		p.sourceHash = sourceSHA256(p.source.Text)
	}
	return p.sourceHash
}

func skipBoundary(line, directive string) bool {
	return strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") &&
		(directive == "SKIPSTART" || directive == "SKIPEND")
}

func (p *sourcePreprocessor) emitSkipped(src model.LogicalLine, statement model.Statement, line string, at model.Location, caseAmbiguous bool) {
	textRef := src.TextRef
	if textRef == (model.TextRef{}) {
		textRef = p.builder.OwnedText(line)
	}
	record := model.StatementRecord{
		Kind: statement.Kind, Location: model.SourceLocation{File: p.source.ID, Line: src.Line, Column: 1}, Text: textRef,
		Command: p.builder.Intern(statement.Command), Name: p.builder.Intern(statement.Name),
		Target: p.builder.Intern(statement.Target), First: p.builder.Intern(statement.First),
		FirstKind: statement.FirstKind, TokenCount: statement.TokenCount,
		OperandStart: operandStart(statement), OperandLen: uint32(len(statement.Operands)),
	}
	if p.sourceAmbiguous() || caseAmbiguous {
		record.Flags |= model.StatementUncertainOperands
	}
	statementID := p.builder.AddStatement(record)
	p.lines = append(p.lines, model.SourceLine{
		Line: src.Line, EndLine: src.EndLine, Statement: statementID,
		ConditionalDepth: uint32(p.conditions.Depth()), Analyze: false, Ambiguous: p.sourceAmbiguous() || caseAmbiguous,
		DeclarationFree: p.decodeLineAmbiguous && !p.source.DecodingAmbiguous && !p.source.SourceSetAmbiguous && !p.markerAmbiguous && !caseAmbiguous,
	})
}

func (p *sourcePreprocessor) checkSyntax(statement model.Statement, assignment model.AssignmentParts, at model.Location) bool {
	line := statement.Text
	policy := requestSyntaxPolicy(p.request)
	invalid := false
	if statement.Kind == model.StatementCommand && statement.Command == "" {
		store := model.NewExprStore()
		id, parsed := model.ParseExecutionExpressionWithPolicy(&store, line, policy)
		node, valid := store.Node(id)
		if !parsed || !valid || node.Kind != model.ExprUnary || (store.Symbol(node.Symbol()) != "++" && store.Symbol(node.Symbol()) != "--") {
			p.add(at, "ERA159", "invalid increment or decrement statement")
			return true
		}
	}
	if p.opaqueCommand(statement, assignment, policy) {
		if !policy.AllowFullWidthSpace && containsUnallowedFullWidthSpace(statement.Text[:operandStart(statement)]) {
			p.add(at, "ERA159", "full-width space is not allowed in expressions")
			return true
		}
		return false
	}
	fullWidthInvalid := false
	printValue := printValueLexingCommand(statement.Command) && (p.request.Engine != "emuera-1824" || printValueExpressionCommand(statement.Command))
	fullWidth := false
	if !policy.AllowFullWidthSpace {
		if printValue {
			fullWidth = printValueUnallowedFullWidth(statement.Text)
		} else {
			fullWidth = p.unallowedFullWidthSpace(statement, assignment, policy)
		}
	}
	if fullWidth {
		p.add(at, "ERA159", "full-width space is not allowed in expressions")
		invalid = true
		fullWidthInvalid = true
	}
	malformedFormatted := false
	if p.conditions.Current() != model.TriUnknown && formattedSyntaxChecked(statement, p.request.Debug) {
		if p.assignmentType(line, assignment) == macroString {
			malformedFormatted = malformedFormattedSyntaxWithCommand(line[:assignment.Start], statement.Command) || malformedFormBody(line[assignment.Equal+1:])
		} else {
			malformedFormatted = malformedFormattedSyntaxWithCommand(line, statement.Command)
		}
	}
	if malformedFormatted {
		p.add(at, "ERA159", "malformed formatted expression")
		invalid = true
	}
	if malformedFormatted || p.skips.Active() || p.conditions.Current() == model.TriUnknown || statement.Command == "" || strings.EqualFold(statement.Command, "SETCOLORBYNAME") || !p.request.Debug && debugOnlyCommand(statement.Command) {
		return invalid
	}
	if !printValue && printValueLexingCommand(statement.Command) {
		if model.HasPrintValueLiteral(statement.Operands, policy) {
			p.add(at, "ERA159", "invalid token in evaluated expression")
			return true
		}
	}
	if printValue {
		if !model.ValidPrintValueLiterals(statement.Operands) {
			p.add(at, "ERA159", "incomplete string escape")
			return true
		}
	}
	printExpression := printValue || printStringExpressionCommand(statement.Command)
	if rawTextCommand(statement.Command) && !printExpression {
		return invalid
	}
	quoteBroken, delimiterError := syntaxIssues(line, printValue)
	if !quoteBroken && delimiterError == "" && !fullWidthInvalid && expressionSyntaxCommand(statement.Command) && !p.syntaxLineAmbiguous && evaluatedExpressionSyntaxInvalid(statement, assignment, p.request, policy) {
		p.add(at, "ERA159", "invalid token in evaluated expression")
		invalid = true
	}
	if !printExpression && assignment.Operator != "" && assignment.Operator != "'=" {
		return invalid
	}
	if quoteBroken {
		p.add(at, "ERA155", "unclosed string literal")
		invalid = true
	} else if line != "" && delimiterError != "" {
		p.add(at, "ERA159", delimiterError)
		invalid = true
	}
	if !quoteBroken && delimiterError == "" {
		if message := callSuffixError(statement, policy); message != "" {
			p.add(at, "ERA159", message)
			invalid = true
		}
	}
	return invalid
}

func (p *sourcePreprocessor) opaqueCommand(statement model.Statement, assignment model.AssignmentParts, policy model.SyntaxPolicy) bool {
	if p.request.ExpressionPolicies == nil || statement.Kind != model.StatementCommand || statement.Command == "" || assignment.Operator != "" {
		return false
	}
	if _, increment := model.ParseIncrement(statement.Text, policy); increment {
		return false
	}
	spec, known := contracts.BuiltinView(statement.Command)
	return !known || !contracts.BuiltinCommandAvailable(spec, p.request.Engine)
}

func printValueUnallowedFullWidth(source string) bool {
	if !strings.ContainsRune(source, '\u3000') {
		return false
	}
	var state runtimelex.QuoteState
	start := 0
	for i := 0; i < len(source); i++ {
		if state.InQuote() {
			state.Consume(source, &i)
			continue
		}
		if source[i] == '"' {
			state.Open(source, i)
			continue
		}
		if source[i] != '\'' {
			continue
		}
		if containsUnallowedFullWidthSpace(source[start:i]) {
			return true
		}
		i = model.PrintValueRawEnd(source, i) - 1
		start = i + 1
	}
	return containsUnallowedFullWidthSpace(source[start:])
}

func (p *sourcePreprocessor) unallowedFullWidthSpace(statement model.Statement, assignment model.AssignmentParts, syntax model.SyntaxPolicy) bool {
	if !strings.ContainsRune(statement.Text, '\u3000') {
		return false
	}
	switch statement.Command {
	case "ENDIF", "ENDSELECT", "DO", "ENDCATCH", "ENDFUNC":
		return containsUnallowedFullWidthSpace(statement.Text[:operandStart(statement)])
	}
	if !rawTextCommand(statement.Command) && !strings.EqualFold(statement.Command, "SETCOLORBYNAME") {
		if assignment.Operator != "" {
			return unallowedFullWidthInStringAssignment(statement.Text, assignment, syntax)
		}
		return containsUnallowedFullWidthSpace(statement.Text)
	}
	start := int(operandStart(statement))
	if statement.Operands == "" {
		start = len(statement.Text)
	}
	if containsUnallowedFullWidthSpace(statement.Text[:start]) {
		return true
	}
	policy, known := p.request.ExpressionPolicies[statement.Command]
	if !known && rawFormStringCommand(statement.Command) {
		policy.Mode = model.ExpressionEvaluationFormatted
	}
	for _, span := range evaluatedOperandSpansWithAssignment(statement, policy, true, p.request.Debug, syntax, assignment) {
		if containsUnallowedFullWidthSpace(statement.Text[span.start:span.end]) {
			return true
		}
	}
	return false
}

func unallowedFullWidthInStringAssignment(source string, parts model.AssignmentParts, policy model.SyntaxPolicy) bool {
	equal := parts.Equal
	if containsUnallowedFullWidthSpace(source[:equal]) {
		return true
	}
	rhs := source[equal+1:]
	if parts.Operator != "=" {
		return containsUnallowedFullWidthSpace(rhs)
	}
	masked := maskOrdinaryQuotedStrings(rhs, policy)
	for _, span := range formattedEvaluatedExpressionSpansWithPolicy(masked, policy) {
		if containsUnallowedFullWidthSpace(rhs[span.start:span.end]) {
			return true
		}
	}
	return false
}

func maskOrdinaryQuotedStrings(source string, policy model.SyntaxPolicy) string {
	masked := []byte(source)
	cursor := model.NewSyntaxCursorWithPolicy(source, policy)
	for {
		token, ok := cursor.Next()
		if !ok {
			break
		}
		if token.Kind != model.TokenString || token.Byte > 0 && source[token.Byte-1] == '@' {
			continue
		}
		start, end := token.Byte+1, token.Byte+token.Width-1
		if start >= end || end > len(masked) {
			continue
		}
		for i := start; i < end; i++ {
			masked[i] = ' '
		}
	}
	return string(masked)
}

func formattedSyntaxChecked(statement model.Statement, debug bool) bool {
	if statement.Command == "" || debugOnlyCommand(statement.Command) && !debug {
		return false
	}
	if rawTextCommand(statement.Command) && !rawFormStringCommand(statement.Command) && !printStringExpressionCommand(statement.Command) && !expressionSyntaxCommand(statement.Command) {
		return false
	}
	return !strings.EqualFold(statement.Command, "SETCOLORBYNAME")
}

func containsUnallowedFullWidthSpace(source string) bool {
	return containsUnallowedFullWidthSpaceDepth(source, 0)
}

func containsUnallowedFullWidthSpaceDepth(source string, depth int) bool {
	if depth > 64 {
		return containsFullWidthInFormattedEnvelope(source)
	}
	if depth == 0 && strings.Count(source, `\@`) > 2*maxFormattedDepth &&
		strings.HasPrefix(model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy()), `\@`) {
		return containsFullWidthInFormattedEnvelope(source)
	}
	quoted, escaped := false, false
	for i := 0; i < len(source); {
		r, size := utf8.DecodeRuneInString(source[i:])
		if quoted {
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == '"' {
				quoted = false
			}
			i += size
			continue
		}
		if r == ';' {
			return false
		}
		if r == '\\' && i+1 < len(source) && source[i+1] == '@' {
			spans, end, complete := formattedSpanAt(source, i)
			if !complete {
				return containsFullWidthInFormattedEnvelope(source[i:])
			}
			for _, span := range spans {
				if containsUnallowedFullWidthSpaceDepth(source[span.start:span.end], depth+1) {
					return true
				}
			}
			i = end + 1
			continue
		}
		if r == '@' && i+1 < len(source) && source[i+1] == '"' {
			end := formattedStringEnd(source, i)
			if end < 0 {
				return false
			}
			body := source[i+2 : end]
			for _, span := range formattedExpressionSpans(body) {
				if containsUnallowedFullWidthSpaceDepth(body[span.start:span.end], depth+1) {
					return true
				}
			}
			i = end + 1
			continue
		}
		if r == '"' {
			quoted = true
		} else if r == '\u3000' {
			return true
		}
		i += size
	}
	return false
}

func containsFullWidthInFormattedEnvelope(source string) bool {
	_, after, ok := strings.Cut(source, `\@`)
	if !ok {
		return false
	}
	rest := after
	last := strings.LastIndex(rest, `\@`)
	if last < 0 {
		return false
	}
	return strings.ContainsRune(rest[:last], '\u3000')
}

func (p *sourcePreprocessor) define(line string, at model.Location) {
	name, value, ok := MacroDeclarationWithPolicy(line, requestSyntaxPolicy(p.request))
	if !ok {
		p.add(at, "ERA135", "invalid #DEFINE")
		return
	}
	agreed, known := p.request.agreedDecodedDefines[p.source.Path][name]
	decodedAgreement := known && agreed == strings.TrimSpace(value) && p.source.DecodingAmbiguous && !p.source.SourceSetAmbiguous && !p.source.LoaderEffectsOpaque && !p.markerAmbiguous
	if !requestSyntaxPolicy(p.request).CaseSensitive {
		name = macroNameKey(name, requestUsesOrdinalIgnoreCase(p.request), requestUsesCommonFold(p.request))
	}
	if p.sourceAmbiguous() && !decodedAgreement || p.syntaxLineAmbiguous {
		names := []string{name}
		if p.syntaxLineAmbiguous && p.request.syntaxPolicyAmbiguous {
			policy := requestSyntaxPolicy(p.request)
			policy.AllowFullWidthSpace = false
			if alternate, _, valid := MacroDeclarationWithPolicy(line, policy); valid {
				if !policy.CaseSensitive {
					alternate = macroNameKey(alternate, requestUsesOrdinalIgnoreCase(p.request), requestUsesCommonFold(p.request))
				}
				if alternate != name {
					names = append(names, alternate)
				}
			}
		}
		for _, uncertain := range names {
			p.prepareMacroMutation(uncertain)
			if p.unknownMacros != nil {
				p.unknownMacros[uncertain] = true
			}
			if p.definedMacros != nil {
				p.definedMacros[uncertain] = true
			}
			if p.ambiguousDefines != nil {
				p.ambiguousDefines[uncertain] = true
			}
		}
		p.invalidateMacroUncertainty()
		return
	}
	caseUncertain := macroCasePolicyUncertain(p.request)
	commonAliasUnknown := requestUsesCommonFold(p.request) && p.unknownMacros != nil && p.unknownMacros[name]
	if p.request.ReservedMacroNames[name] && !caseUncertain {
		p.add(at, "ERA135", fmt.Sprintf("#DEFINE name %q is reserved by the runtime", name))
		return
	}
	if _, exists := p.macros[name]; exists && !caseUncertain {
		if !p.unknownMacros[name] || p.definedMacros[name] {
			p.add(at, "ERA143", fmt.Sprintf("redefined #DEFINE %q", name))
		} else if previous, ok := p.request.headerDefineLocations[name]; p.erh && ok && previous.File != at.File {
			p.add(at, "ERA143", fmt.Sprintf("duplicate #DEFINE %q at %s:%d and %s:%d; header order is unknown", name, previous.File, previous.Line, at.File, at.Line))
		}
	}
	if p.erh && p.request.headerDefineLocations != nil && !caseUncertain && p.conditions.Current() != model.TriUnknown {
		if _, exists := p.request.headerDefineLocations[name]; !exists {
			p.request.headerDefineLocations[name] = at
		}
	}
	p.prepareMacroMutation(name)
	p.invalidateMacroUncertainty()
	p.macros[name] = value
	if p.macroTokens != nil {
		if _, ok := p.macroTokens[value]; !ok {
			p.macroTokens[value] = lexMacroAtoms(value, requestSyntaxPolicy(p.request), false, true)
		}
	}
	if caseUncertain {
		if p.unknownMacros == nil {
			p.unknownMacros = map[string]bool{}
		}
		p.unknownMacros[name] = true
	} else {
		delete(p.unknownMacros, name)
		if commonAliasUnknown {
			if p.unknownMacros == nil {
				p.unknownMacros = map[string]bool{}
			}
			p.unknownMacros[name] = true
		}
	}
	if p.definedMacros != nil {
		p.definedMacros[name] = true
	}
	if requestUsesCommonFold(p.request) {
		p.markCommonMacroAmbiguity(name)
	}
	if p.macroOnly && p.conditions.Current() == model.TriUnknown && p.ambiguousDefines != nil {
		p.ambiguousDefines[name] = true
	}
}

func (p *sourcePreprocessor) markCommonMacroAmbiguity(name string) {
	if p.unknownMacros == nil {
		p.unknownMacros = map[string]bool{}
	}
	alias := strings.ToUpper(name)
	if model.CommonFoldAmbiguous(name) {
		p.prepareMacroMutation(alias)
		p.unknownMacros[name] = true
		p.unknownMacros[alias] = true
	} else if p.unknownMacros[alias] {
		p.unknownMacros[name] = true
	}
}

func (p *sourcePreprocessor) emit(src model.LogicalLine, statement model.Statement, assignment model.AssignmentParts, line string, at model.Location, expanded, syntaxInvalid bool) {
	statement = NormalizeConditionalDirectiveWithPolicy(statement, requestSyntaxPolicy(p.request))
	directive := statement.Command
	emptyNested := -1
	if directive == "ENDIF" && conditionalSourceBoundary(line, directive) && len(p.macroBranches) > 1 && !p.conditionalFlowUncertain {
		branch := p.macroBranches[len(p.macroBranches)-1]
		if branch.active && len(branch.base) == 0 && branch.start < len(p.lines) {
			emptyNested = branch.start
			for _, previous := range p.lines[emptyNested:] {
				if previous.CFGCommand != model.CFGNone {
					continue
				}
				record := p.builder.Reader().StatementRef(previous.Statement)
				if previous.Analyze || record == nil {
					emptyNested = -1
					break
				}
				text := p.builder.Reader().Text(record.Text)
				parsed := model.ParseStatementWithPolicy(text, requestSyntaxPolicy(p.request))
				command := NormalizeConditionalDirectiveWithPolicy(parsed, requestSyntaxPolicy(p.request)).Command
				if !conditionalSourceBoundary(text, command) {
					emptyNested = -1
					break
				}
			}
		}
	}
	caseUncertain := syntaxCasePolicyUncertain(p.request) && sourceCasePolicyUncertain(line, statement) || p.renameLineAmbiguous
	p.caseAmbiguous = caseUncertain
	cfgCommand := p.updateConditional(line, directive, at)
	inactive := p.conditions.Inactive(p.request.Defines)
	skipAmbiguous := p.sourceAmbiguous() || p.syntaxLineAmbiguous || caseUncertain || p.conditions.Current() == model.TriUnknown
	skip, issues := p.skips.ConsumeWithSyntax(line, directive, at, skipAmbiguous, p.conditions.Depth())
	p.caseAmbiguous = false
	if !skipAmbiguous {
		p.candidates = append(p.candidates, issues...)
	}
	analyze := !skip && !inactive
	if conditionalSourceBoundary(line, directive) {
		analyze = !skip && cfgCommand != model.CFGNone
	}
	textRef := src.TextRef
	if expanded || textRef == (model.TextRef{}) {
		textRef = p.builder.OwnedText(line)
	} else if line != src.Text {
		if start := strings.Index(src.Text, line); start >= 0 {
			textRef = textRef.Slice(uint32(start), uint32(len(line)))
		} else {
			textRef = p.builder.OwnedText(line)
		}
	}
	flowInvalid := p.flowIssue(line, statement, at, analyze)
	formCommand, formAmbiguous := p.structure.formContext(statement)
	context := statementCompactContext{
		file: p.source.ID, line: src.Line, text: textRef, builder: p.builder,
		typedOperands: p.request.TypedOperands[directive], flowTypedOperands: p.request.FlowTypedOperands[directive],
		expressionPolicy: p.request.ExpressionPolicies[directive], debug: p.request.Debug,
		syntaxInvalid: syntaxInvalid,
		formCommand:   formCommand, formAmbiguous: formAmbiguous || p.syntaxLineAmbiguous || caseUncertain,
		callExpressions:           &p.callExpressions,
		caseSensitive:             requestSyntaxPolicy(p.request).CaseSensitive,
		functionCaseSensitive:     requestSyntaxPolicy(p.request).CaseSensitive || requestSyntaxPolicy(p.request).CommandCaseSensitive,
		functionOrdinalIgnoreCase: requestUsesOrdinalIgnoreCase(p.request),
		functionCommonFold:        requestUsesCommonFold(p.request),
		namePolicy:                model.NamePolicyForRuntime(p.request.Runtime),
		syntaxPolicy:              requestSyntaxPolicy(p.request),
	}
	_, context.policyKnown = p.request.ExpressionPolicies[directive]
	context.opaqueOperands = p.opaqueCommand(statement, assignment, context.syntaxPolicy)
	context.syntaxUncertain = p.syntaxLineAmbiguous || caseUncertain
	record := compactStatement(statement, assignment, context)
	if syntaxInvalid {
		record.Flags |= model.StatementSyntaxInvalid
	}
	if flowInvalid {
		record.Flags |= model.StatementFlowInvalid
	}
	if p.ambiguousMacro || p.conditions.AmbiguousDepth() > 0 || context.syntaxUncertain || p.conditionalFlowUncertain {
		record.Flags |= model.StatementUncertainOperands
	}
	if p.conditions.AmbiguousDepth() > 0 && !p.conditions.HasAmbiguousParent() && !p.ambiguousMacro && !context.syntaxUncertain && !p.conditionalFlowUncertain && !syntaxInvalid && !flowInvalid {
		record.Flags |= model.StatementConditionalPresence
	}
	if p.conditions.AmbiguousDepth() > 0 {
		if p.regionGuards == nil {
			p.regionGuards = make(map[uint32]model.SourceGuard)
		}
		if !p.ambiguousMacro && !context.syntaxUncertain && !expanded {
			p.regionGuards[src.Line] = p.conditions.Guard()
		}
	}
	statementID := p.builder.AddStatement(record)
	if analyze {
		p.structure.consume(statementID, statement)
	}
	p.lines = append(p.lines, model.SourceLine{
		Line: src.Line, EndLine: src.EndLine, Statement: statementID, CFGCommand: cfgCommand,
		ConditionalDepth: uint32(p.conditions.AmbiguousDepth()), Analyze: analyze,
		Ambiguous: p.sourceAmbiguous() || p.ambiguousMacro || context.syntaxUncertain || p.conditionalFlowUncertain,
		DeclarationFree: (p.decodeLineAmbiguous && !p.source.DecodingAmbiguous && !p.source.SourceSetAmbiguous && !p.markerAmbiguous && !context.syntaxUncertain ||
			p.syntaxLineAmbiguous && src.Line == src.EndLine && !p.sourceAmbiguous() && !p.ambiguousMacro) && !p.renameLineAmbiguous,
	})
	if emptyNested >= 0 {
		for i := emptyNested; i < len(p.lines); i++ {
			p.lines[i].Analyze = false
			p.lines[i].CFGCommand = model.CFGNone
		}
	}
	if cfgCommand == model.CFGPPFinal && p.conditions.Depth() == 0 {
		if p.barrierOpen != 0 && p.resolveConditionalRegion() {
			p.conditionalFlowUncertain = false
		}
		p.barrierOpen = 0
		clear(p.regionGuards)
	}
}

func conditionalBoundary(directive string) bool {
	return directive == "ENDIF" || directive == "ELSE" || strings.HasPrefix(directive, "IF_") || strings.HasPrefix(directive, "ELSEIF_")
}

func conditionalSourceBoundary(line, directive string) bool {
	return strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && conditionalBoundary(directive)
}

func (p *sourcePreprocessor) flowIssue(line string, statement model.Statement, at model.Location, analyze bool) bool {
	if !analyze {
		return false
	}
	trimmed := model.TrimSyntaxSpace(line, requestSyntaxPolicy(p.request))
	if strings.HasPrefix(trimmed, ":") {
		p.add(at, "ERA054", "line begins with invalid character ':'; local labels begin with '$'")
		return true
	}
	if strings.HasPrefix(trimmed, "@") && statement.Kind != model.StatementFunction ||
		strings.HasPrefix(trimmed, "$") && statement.Kind != model.StatementLabel {
		p.add(at, "ERA055", "invalid or missing label name")
		return true
	}
	return false
}

func checkSIFStructure(source model.SourceFile, lines []model.SourceLine, reader model.IRReader) []model.DiagnosticCandidate {
	c := sifStructureChecker{source: source, reader: reader}
	for i := range lines {
		c.consume(&lines[i])
	}
	c.addMissing()
	return c.candidates
}

type sifStructureChecker struct {
	source           model.SourceFile
	reader           model.IRReader
	pending          *model.SourceLine
	pendingUncertain bool
	candidates       []model.DiagnosticCandidate
}

func (c *sifStructureChecker) addMissing() {
	if c.pending == nil {
		return
	}
	if !c.pendingUncertain {
		c.candidates = append(c.candidates, model.DiagnosticCandidate{
			At: model.Location{File: c.source.Path, Line: int(c.pending.Line), Column: 1}, Code: "ERA034", Message: "SIF has no following statement",
		})
	}
	c.pending = nil
	c.pendingUncertain = false
}

func (c *sifStructureChecker) consume(line *model.SourceLine) {
	if line.SIFBreak {
		c.addMissing()
		return
	}
	if !line.Analyze || line.Statement == 0 {
		return
	}
	source := c.source
	source.IR = c.reader
	statement := source.StatementAt(line.Statement)
	record, _ := source.IR.Statement(line.Statement)
	uncertain := line.Ambiguous || line.ConditionalDepth != 0 || record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0
	if c.pending != nil {
		// Runtime removes conditional directives before resolving SIF adjacency.
		if statement.Kind != model.StatementDirective {
			if uncertain || c.pendingUncertain {
				c.pending = nil
				c.pendingUncertain = false
			} else {
				c.consumePending(line, statement)
			}
		}
	}
	if statement.Command == "SIF" {
		current := *line
		c.pending = &current
		c.pendingUncertain = uncertain
	}
}

func (c *sifStructureChecker) consumePending(line *model.SourceLine, statement model.Statement) {
	if !sifGuardedStatement(statement) {
		c.addMissing()
		return
	}
	if line.Line > c.pending.EndLine+1 {
		if !c.pendingUncertain {
			c.candidates = append(c.candidates, model.DiagnosticCandidate{
				At: model.Location{File: c.source.Path, Line: int(c.pending.Line), Column: 1}, Code: "ERA208",
				Message: "SIF guards an executable statement that is not on the immediately following physical line",
			})
		}
	}
	c.pending = nil
	c.pendingUncertain = false
}

func sifGuardedStatement(statement model.Statement) bool {
	command := statement.Command
	if statement.Kind == model.StatementFunction || statement.Kind == model.StatementLabel || strings.HasPrefix(command, "#") || partialCommand(command) {
		return false
	}
	if command == "" {
		return statement.Kind == model.StatementCommand && (strings.HasPrefix(statement.Text, "++") || strings.HasPrefix(statement.Text, "--"))
	}
	return command != "SKIPSTART" && command != "SKIPEND"
}

func partialCommand(command string) bool {
	if runtimelex.PrintDataCommand(command) {
		return true
	}
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT",
		"FOR", "NEXT", "REPEAT", "REND", "WHILE", "WEND", "DO", "LOOP", "SIF",
		"DATA", "DATAFORM", "DATALIST", "ENDLIST", "ENDDATA", "STRDATA", "NOSKIP", "ENDNOSKIP",
		"TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "CATCH", "ENDCATCH",
		"TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "FUNC", "ENDFUNC":
		return true
	default:
		return false
	}
}
