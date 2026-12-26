package lineage

import (
	"math"
	"strings"
	"unicode"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func sourceForBounds(start, end, step int) (int, int, bool) {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return 0, 0, false
	}
	if step > 0 {
		last, ok := sourceCheckedForLast(start, end, step)
		return start, last, ok
	}
	last, ok := sourceCheckedForLast(start, end, step)
	return last, start, ok
}

func sourceCheckedForLast(start, end, step int) (int, bool) {
	if step > 0 {
		delta := end - 1 - start
		if delta < 0 {
			return 0, false
		}
		return sourceCheckedAdd(start, delta/step*step)
	}
	delta := start - 1 - end
	if delta < 0 || step == math.MinInt {
		return 0, false
	}
	return sourceCheckedAdd(start, delta/(-step)*step)
}

func sourceCheckedAdd(left, right int) (int, bool) {
	if right > 0 && left > math.MaxInt-right || right < 0 && left < math.MinInt-right {
		return 0, false
	}
	return left + right, true
}

func sourceIsAssignment(source string) bool {
	source = trimSyntaxSpace(source, defaultSyntaxPolicy())
	if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "#") || strings.HasPrefix(source, "@") {
		return false
	}
	if _, _, _, ok := syntax.StatementAssignmentParts(source, defaultSyntaxPolicy()); ok {
		return true
	}
	state := sourceAssignmentState{}
	for index := 0; index < len(source); index++ {
		if state.skip(source[index]) {
			continue
		}
		if index+1 < len(source) && (source[index:index+2] == "++" || source[index:index+2] == "--") {
			return true
		}
	}
	return false
}

type sourceAssignmentState struct {
	depth           int
	quoted, escaped bool
}

func (s *sourceAssignmentState) skip(character byte) bool {
	if s.quoted {
		s.consumeQuoted(character)
		return true
	}
	switch character {
	case '"':
		s.quoted = true
	case '(', '[', '{':
		s.depth++
	case ')', ']', '}':
		if s.depth > 0 {
			s.depth--
		}
	default:
		return s.depth != 0
	}
	return true
}

func (s *sourceAssignmentState) consumeQuoted(character byte) {
	if s.escaped {
		s.escaped = false
		return
	}
	if character == '\\' {
		s.escaped = true
		return
	}
	if character == '"' {
		s.quoted = false
	}
}

func sourceBodyCommandWithPolicy(source string, syntax SyntaxPolicy) string {
	source = trimSyntaxSpace(source, syntax)
	if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "#") || strings.HasPrefix(source, "@") {
		return ""
	}
	end := 0
	for end < len(source) {
		r := rune(source[end])
		if !unicode.IsLetter(r) && r != '_' {
			break
		}
		end++
	}
	command := source[:end]
	if syntax.CommandCaseSensitive || syntax.CaseSensitive {
		return command
	}
	return key(command)
}

func sourceWritesCounter(source, counter string, policies ...NamePolicy) bool {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	return syntax.AssignmentWritesName(source, counter, policy, defaultSyntaxPolicy())
}

var sourceStraightForCommands = map[string]struct {
}{"": {}, "DATA": {}, "PRINT": {}, "PRINTL": {}, "PRINTS": {}, "PRINTW": {}}

func sourceStraightForStatement(source, counter string) bool {
	if sourceIsAssignment(source) {
		return !sourceContainsCounterMutation(source, counter)
	}
	_, allowed := sourceStraightForCommands[sourceBodyCommandWithPolicy(source, defaultSyntaxPolicy())]
	return allowed
}

func sourceTarget(operands string) string {
	return proofcfg.TargetWithPolicy(operands, defaultNamePolicy())
}

func sourceDigest(source string) string { return engine.LineageSourceDigest(source) }

func summarySourceOperandParts(source string) []string {
	return engine.LineageSourceOperandParts(source)
}

func statementEvaluationOperands(source string, profile EngineProfile, syntax SyntaxPolicy) ([]string, bool) {
	return engine.LineageStatementEvaluationOperands(source, profile, syntax)
}

func sourceFormTargetCommand(command string) bool { return proofcfg.FormTargetCommand(command) }
func topologyStops(command string) bool           { return proofcfg.TopologyStops(command) }
func structuredClose(command string) bool         { return proofcfg.StructuredClose(command) }
func tryGotoCommand(command string) bool          { return proofcfg.TryGotoCommand(command) }
func structuredOpen(command string, _ int) (struct{}, bool) {
	return struct{}{}, proofcfg.StructuredOpen(command)
}
