package frontend

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type ConditionalState struct {
	frames  []conditionalFrame
	matches []bool
}

type conditionalFrame struct {
	current, taken             model.TriState
	ambiguous, syntaxAmbiguous bool
	openLine, arm              uint32
}

func (s *ConditionalState) Update(line, directive string, at model.Location, defines map[string]bool) []model.DiagnosticCandidate {
	return s.UpdateResolved(line, directive, at, func(name string) model.TriState {
		if defines == nil {
			return model.TriUnknown
		}
		if defines[name] {
			return model.TriEnabled
		}
		return model.TriDisabled
	})
}

func (s *ConditionalState) UpdateResolved(line, directive string, at model.Location, resolve func(string) model.TriState) []model.DiagnosticCandidate {
	if !strings.HasPrefix(line, "[") || !strings.HasSuffix(line, "]") {
		return nil
	}
	warn := func(message string) []model.DiagnosticCandidate {
		return []model.DiagnosticCandidate{{At: at, Code: "ERA145", Message: message}}
	}
	switch {
	case strings.HasPrefix(directive, "IF_"):
		condition := resolve(strings.TrimPrefix(directive, "IF_"))
		s.frames = append(s.frames, conditionalFrame{current: condition, taken: condition, ambiguous: condition == model.TriUnknown, openLine: uint32(at.Line)})
		s.matches = append(s.matches, false)
	case directive == "ELSE" || strings.HasPrefix(directive, "ELSEIF_"):
		if len(s.matches) == 0 {
			return warn("conditional-compile terminator without opening [IF_…]")
		}
		last := len(s.matches) - 1
		seenElse := s.matches[last]
		s.matches = s.matches[:last]
		if seenElse {
			return warn("conditional-compile branch after [ELSE]")
		}
		s.matches = append(s.matches, directive == "ELSE")
		frame := &s.frames[len(s.frames)-1]
		frame.arm++
		condition := model.TriEnabled
		if directive != "ELSE" {
			condition = resolve(strings.TrimPrefix(directive, "ELSEIF_"))
		}
		frame.current = conditionalAnd(conditionalNot(frame.taken), condition)
		frame.taken = conditionalOr(frame.taken, condition)
		frame.ambiguous = frame.ambiguous || frame.current == model.TriUnknown
	case directive == "ENDIF":
		if len(s.matches) == 0 {
			return warn("conditional-compile terminator without opening [IF_…]")
		}
		s.matches = s.matches[:len(s.matches)-1]
		s.frames = s.frames[:len(s.frames)-1]
	}
	return nil
}

func conditionalAnd(a, b model.TriState) model.TriState {
	if a == model.TriDisabled || b == model.TriDisabled {
		return model.TriDisabled
	}
	if a == model.TriEnabled && b == model.TriEnabled {
		return model.TriEnabled
	}
	return model.TriUnknown
}

func conditionalNot(value model.TriState) model.TriState {
	if value == model.TriEnabled {
		return model.TriDisabled
	}
	if value == model.TriDisabled {
		return model.TriEnabled
	}
	return model.TriUnknown
}

func conditionalOr(a, b model.TriState) model.TriState {
	return conditionalNot(conditionalAnd(conditionalNot(a), conditionalNot(b)))
}

func (s *ConditionalState) Current() model.TriState {
	if len(s.frames) == 0 {
		return model.TriEnabled
	}
	return s.frames[len(s.frames)-1].current
}

func (s *ConditionalState) Guard() model.SourceGuard {
	if len(s.frames) == 0 {
		return model.SourceGuard{State: model.TriEnabled}
	}
	frame := s.frames[len(s.frames)-1]
	return model.SourceGuard{OpenLine: frame.openLine, Arm: frame.arm, State: frame.current}
}

func (s *ConditionalState) Depth() int { return len(s.frames) }

func (s *ConditionalState) canTransition(directive string) bool {
	if len(s.matches) == 0 {
		return false
	}
	return directive == "ENDIF" || !s.matches[len(s.matches)-1]
}

func (s *ConditionalState) AmbiguousDepth() int {
	count := 0
	for _, frame := range s.frames {
		if frame.ambiguous || frame.syntaxAmbiguous {
			count++
		}
	}
	return count
}

func (s *ConditionalState) HasAmbiguousParent() bool {
	for _, frame := range s.frames[:max(0, len(s.frames)-1)] {
		if frame.ambiguous || frame.syntaxAmbiguous {
			return true
		}
	}
	return false
}

func (s *ConditionalState) MarkSyntaxAmbiguous() {
	if len(s.frames) != 0 {
		s.frames[len(s.frames)-1].syntaxAmbiguous = true
	}
}

func (s *ConditionalState) Inactive(_ map[string]bool) bool {
	return s.Current() == model.TriDisabled
}

func (s *ConditionalState) Finish(file string) []model.DiagnosticCandidate {
	if len(s.matches) == 0 {
		return nil
	}
	for _, frame := range s.frames {
		if frame.syntaxAmbiguous {
			return nil
		}
	}
	return []model.DiagnosticCandidate{{
		At: model.Location{File: file, Line: 1, Column: 1}, Code: "ERA036",
		Message: "unclosed conditional-compile block",
	}}
}

type skipBlock struct {
	at               model.Location
	conditionalDepth int
	reported         bool
	syntaxAmbiguous  bool
	matches          []string
	nested           bool
}

type SkipState struct{ blocks []skipBlock }

func (s *SkipState) Active() bool { return len(s.blocks) > 0 }

func (s *SkipState) AllowsConditional(directive string, depth int) bool {
	if !s.Active() || strings.HasPrefix(directive, "IF_") {
		return true
	}
	block := &s.blocks[len(s.blocks)-1]
	return depth > block.conditionalDepth && len(block.matches) > 0 && block.matches[len(block.matches)-1] != "SKIPEND"
}

func (s *SkipState) Start() (model.Location, bool) {
	if len(s.blocks) == 0 {
		return model.Location{}, false
	}
	return s.blocks[len(s.blocks)-1].at, true
}

func (s *SkipState) Consume(line, directive string, at model.Location) (bool, []model.DiagnosticCandidate) {
	return s.ConsumeWithSyntax(line, directive, at, false)
}

func (s *SkipState) ConsumeWithSyntax(line, directive string, at model.Location, syntaxAmbiguous bool, conditionalDepth ...int) (bool, []model.DiagnosticCandidate) {
	bracketed := strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]")
	depth := 0
	if len(conditionalDepth) != 0 {
		depth = conditionalDepth[0]
	}
	issue := func(code, message string, at model.Location) []model.DiagnosticCandidate {
		return []model.DiagnosticCandidate{{At: at, Code: code, Message: message}}
	}
	switch {
	case bracketed && directive == "SKIPSTART":
		if s.Active() {
			if syntaxAmbiguous {
				s.blocks[len(s.blocks)-1].syntaxAmbiguous = true
			}
			return true, issue("ERA039", "[SKIPSTART] cannot be nested", at)
		}
		s.blocks = append(s.blocks, skipBlock{at: at, conditionalDepth: depth, syntaxAmbiguous: syntaxAmbiguous, matches: []string{"SKIPEND"}})
		return true, nil
	case bracketed && directive == "SKIPEND":
		if !s.Active() {
			return true, issue("ERA028", "[SKIPEND] without [SKIPSTART]", at)
		}
		if syntaxAmbiguous {
			s.blocks[len(s.blocks)-1].syntaxAmbiguous = true
		}
		block := &s.blocks[len(s.blocks)-1]
		if len(block.matches) == 0 {
			return true, issue("ERA028", "[SKIPEND] without matching [SKIPSTART]", at)
		}
		last := len(block.matches) - 1
		if block.matches[last] != "SKIPEND" {
			block.matches = block.matches[:last]
			return true, issue("ERA028", "[SKIPSTART] should be closed with [SKIPEND]", at)
		}
		if depth != block.conditionalDepth && !block.nested {
			return true, issue("ERA028", "[SKIPSTART] should be closed with [SKIPEND]", at)
		}
		s.blocks = s.blocks[:len(s.blocks)-1]
		return true, nil
	case s.Active():
		last := len(s.blocks) - 1
		block := &s.blocks[last]
		if bracketed {
			switch {
			case strings.HasPrefix(directive, "IF_"):
				block.nested = true
				block.matches = append(block.matches, "ELSEIF")
			case directive == "ENDIF" || directive == "ELSE" || strings.HasPrefix(directive, "ELSEIF_"):
				if len(block.matches) > 0 {
					top := len(block.matches) - 1
					match := block.matches[top]
					block.matches = block.matches[:top]
					if match == "ELSEIF" && directive != "ENDIF" {
						if directive == "ELSE" {
							match = "ENDIF"
						}
						block.matches = append(block.matches, match)
					}
				}
			}
		}
		if !s.blocks[last].reported {
			s.blocks[last].reported = true
			return true, issue("ERA201", "[SKIPSTART] begins a non-empty source region excluded by Emuera", s.blocks[last].at)
		}
		return true, nil
	default:
		return false, nil
	}
}

func (s *SkipState) Finish() []model.DiagnosticCandidate {
	issues := make([]model.DiagnosticCandidate, 0, len(s.blocks))
	for _, block := range s.blocks {
		if block.syntaxAmbiguous {
			continue
		}
		issues = append(issues, model.DiagnosticCandidate{
			At: block.at, Code: "ERA029", Message: "unclosed [SKIPSTART] block",
		})
	}
	return issues
}

func NormalizeConditionalDirective(statement model.Statement) model.Statement {
	return NormalizeConditionalDirectiveWithPolicy(statement, model.DefaultSyntaxPolicy())
}

func NormalizeConditionalDirectiveWithPolicy(statement model.Statement, policy model.SyntaxPolicy) model.Statement {
	if statement.Kind != model.StatementDirective || statement.Command != "IF" && statement.Command != "ELSEIF" {
		return statement
	}
	name := model.TrimSyntaxSpace(statement.Operands, policy)
	if strings.HasPrefix(statement.Text, "[") && strings.HasSuffix(statement.Text, "]") {
		text := statement.Text[1 : len(statement.Text)-1]
		if directive, ok := runtimelex.ParseDirective(text, policy.AllowFullWidthSpace); ok && (directive.Kind == runtimelex.DirectiveIf || directive.Kind == runtimelex.DirectiveElseIf) {
			name = text[directive.ArgStart:directive.ArgEnd]
		}
	}
	if !policy.CaseSensitive {
		name = strings.ToUpper(name)
	}
	if name != "" {
		statement.Command += "_" + name
	}
	return statement
}

func PreprocessorError(line string, statement model.Statement) (string, string) {
	return PreprocessorErrorWithPolicy(line, statement, model.DefaultSyntaxPolicy())
}

func PreprocessorErrorWithPolicy(line string, statement model.Statement, policy model.SyntaxPolicy) (string, string) {
	line = model.TrimSyntaxSpace(line, policy)
	if !strings.HasPrefix(line, "[") || strings.HasPrefix(line, "[[") {
		return "", ""
	}
	if !strings.HasSuffix(line, "]") || statement.Kind != model.StatementDirective {
		return "ERA041", "malformed preprocessor directive"
	}
	command := statement.Command
	if !knownPreprocessorCommand(command) {
		return "ERA041", "unknown preprocessor directive [" + command + "]"
	}
	hasArguments := model.TrimSyntaxSpace(statement.Operands, policy) != ""
	return preprocessorArgumentError(command, statement.Operands, hasArguments, policy)
}

func ValidatePreprocessorDirective(line string, statement model.Statement) (code, message string, apply bool) {
	return ValidatePreprocessorDirectiveWithPolicy(line, statement, model.DefaultSyntaxPolicy())
}

func ValidatePreprocessorDirectiveWithPolicy(line string, statement model.Statement, policy model.SyntaxPolicy) (code, message string, apply bool) {
	result := ValidatePreprocessorDirectiveDetailed(line, statement, policy)
	return result.Code, result.Message, result.Apply
}

type PreprocessorDirectiveValidation struct {
	Source    string
	Statement model.Statement
	Code      string
	Message   string
	Apply     bool
}

func ValidatePreprocessorDirectiveDetailed(line string, statement model.Statement, policy model.SyntaxPolicy) PreprocessorDirectiveValidation {
	trimmed := strings.TrimLeftFunc(line, func(r rune) bool { return model.IsSyntaxSpaceWithPolicy(r, policy) })
	if !strings.HasPrefix(trimmed, "[") {
		code, message := PreprocessorErrorWithPolicy(line, statement, policy)
		return PreprocessorDirectiveValidation{Source: trimmed, Statement: statement, Code: code, Message: message}
	}
	close := strings.IndexByte(trimmed, ']')
	if close < 0 {
		if source, canonical, ok := recoverableConditionalStatement(statement, policy); ok {
			return PreprocessorDirectiveValidation{
				Source: source, Statement: canonical, Code: "ERA041",
				Message: "malformed preprocessor directive", Apply: true,
			}
		}
		code, message := PreprocessorErrorWithPolicy(trimmed, statement, policy)
		return PreprocessorDirectiveValidation{Source: trimmed, Statement: statement, Code: code, Message: message}
	}
	source := model.TrimSyntaxSpace(trimmed[:close+1], policy)
	canonical := model.ParseStatementWithPolicy(source, policy)
	code, message := PreprocessorErrorWithPolicy(source, canonical, policy)
	if code != "" {
		if code == "ERA040" {
			if recoveredSource, recovered, ok := recoverableConditionalStatement(canonical, policy); ok {
				return PreprocessorDirectiveValidation{
					Source: recoveredSource, Statement: recovered, Code: code,
					Message: message, Apply: true,
				}
			}
		}
		return PreprocessorDirectiveValidation{Source: source, Statement: canonical, Code: code, Message: message}
	}
	tail := trimmed[close+1:]
	if tail != "" {
		return PreprocessorDirectiveValidation{
			Source: source, Statement: canonical, Code: "ERA041",
			Message: "malformed preprocessor directive", Apply: true,
		}
	}
	return PreprocessorDirectiveValidation{Source: source, Statement: canonical, Apply: true}
}

func recoverableConditionalStatement(statement model.Statement, policy model.SyntaxPolicy) (string, model.Statement, bool) {
	if statement.Command != "IF" && statement.Command != "ELSEIF" {
		return "", model.Statement{}, false
	}
	operands := model.TrimSyntaxSpace(statement.Operands, policy)
	cursor := model.NewWhitespaceFieldCursorWithPolicy(operands, policy)
	name, _, _, ok := cursor.Next()
	if !ok {
		return "", model.Statement{}, false
	}
	source := "[" + statement.Command + " " + name + "]"
	return source, model.ParseStatementWithPolicy(source, policy), true
}

func knownPreprocessorCommand(command string) bool {
	switch command {
	case "IF", "ELSEIF", "IF_DEBUG", "IF_NDEBUG", "ELSE", "ENDIF", "SKIPSTART", "SKIPEND":
		return true
	default:
		return strings.HasPrefix(command, "IF_") || strings.HasPrefix(command, "ELSEIF_")
	}
}

func preprocessorArgumentError(command, operands string, hasArguments bool, policy model.SyntaxPolicy) (string, string) {
	switch command {
	case "IF", "ELSEIF":
		if !hasArguments {
			return "ERA040", "[" + command + "] requires a macro name"
		}
		if model.WhitespaceFieldCountWithPolicy(operands, policy) != 1 {
			return "ERA040", "[" + command + "] accepts exactly one macro name"
		}
	case "IF_DEBUG", "IF_NDEBUG", "ELSE", "ENDIF", "SKIPSTART", "SKIPEND":
		if hasArguments {
			return "ERA040", "[" + command + "] does not accept arguments"
		}
	default:
		if (strings.HasPrefix(command, "IF_") || strings.HasPrefix(command, "ELSEIF_")) && hasArguments {
			return "ERA040", "[" + command + "] does not accept arguments"
		}
	}
	return "", ""
}

func SharpDirectiveError(line, directive string, erbFile, erhFile bool) (string, string) {
	return SharpDirectiveErrorWithPolicy(line, directive, erbFile, erhFile, model.DefaultSyntaxPolicy())
}

func SharpDirectiveErrorWithPolicy(line, directive string, erbFile, erhFile bool, policy model.SyntaxPolicy) (string, string) {
	sharp := strings.HasPrefix(model.TrimSyntaxSpace(line, policy), "#")
	if erhFile && !sharp {
		return "ERA044", ".ERH source line must begin with a sharp directive"
	}
	if !sharp {
		return "", ""
	}
	if directive == "" {
		return "ERA043", "malformed sharp directive"
	}
	if erbFile {
		switch directive {
		case "#SINGLE", "#LATER", "#PRI", "#ONLY", "#FUNCTION", "#FUNCTIONS", "#LOCALSIZE", "#LOCALSSIZE", "#DIM", "#DIMS":
			return "", ""
		}
	} else if erhFile {
		switch directive {
		case "#FUNCTION", "#FUNCTIONS":
			return "ERA044", "unknown or unsupported ERH sharp directive " + directive
		case "#DEFINE", "#DIM", "#DIMS":
			return "", ""
		}
		return "ERA044", "unknown or unsupported ERH sharp directive " + directive
	}
	return "ERA043", "unknown or unsupported sharp directive " + directive
}

func SharpDirectiveTrailingWarning(line, directive string, erbFile, erhFile bool) (string, string) {
	return SharpDirectiveTrailingWarningWithPolicy(line, directive, erbFile, erhFile, model.DefaultSyntaxPolicy())
}

func SharpDirectiveTrailingWarningWithPolicy(line, directive string, erbFile, erhFile bool, policy model.SyntaxPolicy) (string, string) {
	if !erbFile || erhFile || !zeroArgumentSharpDirective(directive) {
		return "", ""
	}
	statement := model.ParseStatementWithPolicy(line, policy)
	if statement.Command != directive {
		return "", ""
	}
	if model.TrimSyntaxSpace(statement.Text, policy) != directive {
		return "ERA043", directive + " does not accept trailing tokens"
	}
	return "", ""
}

func zeroArgumentSharpDirective(directive string) bool {
	switch directive {
	case "#SINGLE", "#LATER", "#PRI", "#ONLY", "#FUNCTION", "#FUNCTIONS":
		return true
	default:
		return false
	}
}
