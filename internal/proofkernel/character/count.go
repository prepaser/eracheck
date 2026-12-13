package character

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// CharacterCountWitness binds one exact CHARANUM transition to its source.
// The verifier reparses every operand; no frontend-resolved command or index
// is accepted as evidence.
type CharacterCountWitness struct {
	Source   string
	Previous value.Value
	Value    value.Value
	Catalog  source.CharacterCatalog
	GameBase source.GameBaseDefaultCharacterWitness
}

// VerifyCharacterCount certifies the small set of character commands whose
// exact post-count is determined by literal source operands.
func VerifyCharacterCount(witness CharacterCountWitness) bool {
	command, operands, ok := sourceCharacterCountCommand(witness.Source)
	if !ok {
		return false
	}
	switch command {
	case "DELALLCHARA":
		return len(operands) == 0 && witness.Value == value.Constant(0)
	case "ADDVOIDCHARA":
		next, ok := characterCountAdd(witness.Previous, 1)
		return len(operands) == 0 && ok && witness.Value == value.Constant(next)
	case "ADDDEFCHARA":
		defaultCharacter, ok := source.VerifyGameBaseDefaultCharacter(witness.GameBase)
		if !ok || len(operands) != 0 {
			return false
		}
		delta := 1
		if defaultCharacter > 0 {
			delta = 2
		}
		next, ok := characterCountAdd(witness.Previous, delta)
		return ok && witness.Value == value.Constant(next)
	case "ADDCHARA", "ADDSPCHARA":
		return verifyCharacterCountCatalogAdd(witness, command, operands)
	case "ADDCOPYCHARA":
		next, ok := verifyCharacterCountCopies(witness.Previous, operands)
		return ok && witness.Value == value.Constant(next)
	case "DELCHARA":
		next, ok := verifyCharacterCountDeletes(witness.Previous, operands)
		return ok && witness.Value == value.Constant(next)
	case "COPYCHARA", "SWAPCHARA":
		return verifyCharacterCountPreserve(witness.Previous, operands) && witness.Value == witness.Previous
	case "PICKUPCHARA":
		next, ok := verifyCharacterCountPickup(witness.Previous, operands)
		return ok && witness.Value == value.Constant(next)
	default:
		return false
	}
}

// VerifyCharacterCountCopyPrefix derives the count before a literal ADDCOPYCHARA operand from an authenticated previous count.
func VerifyCharacterCountCopyPrefix(source string, previous value.Value, argument int, argumentSource string) (value.Value, bool) {
	command, operands, ok := sourceCharacterCountCommand(source)
	if !ok || command != "ADDCOPYCHARA" || argument < 0 || argument >= len(operands) || !previous.Constant() || previous.Min < 0 || previous.Min > math.MaxInt32 {
		return value.Unknown(), false
	}
	text := strings.TrimSpace(source)
	parts := strings.Split(strings.TrimSpace(text[len(command):]), ",")
	if len(parts) != len(operands) || strings.TrimSpace(parts[argument]) != strings.TrimSpace(argumentSource) {
		return value.Unknown(), false
	}
	if argument == 0 {
		return previous, true
	}
	if previous.Min > math.MaxInt32-argument {
		return value.Unknown(), false
	}
	count, valid := verifyCharacterCountCopies(previous, operands[:argument])
	if !valid {
		return value.Unknown(), false
	}
	return value.Constant(count), true
}

func sourceCharacterCountCommand(source string) (string, []int, bool) {
	source = strings.TrimSpace(source)
	end := strings.IndexAny(source, " \t(,:")
	if end < 0 {
		end = len(source)
	}
	command, _ := policy.DefaultNamePolicy().Normalize(policy.NameFunctions, source[:end])
	switch command {
	case "DELALLCHARA", "ADDVOIDCHARA", "ADDDEFCHARA", "ADDCHARA", "ADDSPCHARA", "ADDCOPYCHARA", "DELCHARA", "COPYCHARA", "SWAPCHARA", "PICKUPCHARA":
	default:
		return "", nil, false
	}
	if len(source) == len(command) {
		return command, nil, true
	}
	if source[len(command)] != ' ' && source[len(command)] != '\t' {
		return "", nil, false
	}
	rest := strings.TrimSpace(source[len(command):])
	if rest == "" {
		return command, nil, true
	}
	parts := strings.Split(rest, ",")
	operands := make([]int, len(parts))
	for index, part := range parts {
		value, ok := sourceCharacterCountLiteral(part)
		if !ok {
			return "", nil, false
		}
		operands[index] = value
	}
	return command, operands, true
}

func sourceCharacterCountLiteral(text string) (int, bool) {
	arena := syntax.NewArena()
	expression, ok := syntax.Parse(arena, strings.TrimSpace(text), policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
	if !ok {
		return 0, false
	}
	return exactInteger(expression)
}

func exactInteger(expression syntax.Ref) (int, bool) {
	node := expression.Node()
	if node.Kind == syntax.Integer {
		return node.Value, true
	}
	operator := expression.Symbol()
	if node.Kind != syntax.Unary || operator != "-" && operator != "+" {
		return 0, false
	}
	result, ok := exactInteger(expression.Child(node.Left))
	if !ok || operator != "-" {
		return result, ok
	}
	if result == -result && result != 0 {
		return 0, false
	}
	return -result, true
}

func verifyCharacterCountCatalogAdd(witness CharacterCountWitness, command string, operands []int) bool {
	if len(operands) == 0 || !witness.Previous.Constant() {
		return false
	}
	ids := make([]int64, len(operands))
	for index, operand := range operands {
		ids[index] = int64(operand)
	}
	if source.VerifyCharacterEffect(source.CharacterEffectWitness{
		Source: witness.Source, Command: command, IDs: ids, Catalog: witness.Catalog,
	}) != source.CharacterEffectCertified {
		return false
	}
	next, ok := characterCountAdd(witness.Previous, len(operands))
	return ok && witness.Value == value.Constant(next)
}

func verifyCharacterCountCopies(previous value.Value, operands []int) (int, bool) {
	if !previous.Constant() || previous.Min < 0 || len(operands) == 0 {
		return 0, false
	}
	count := previous.Min
	for _, operand := range operands {
		if !characterCountIndex(operand, count) {
			return 0, false
		}
		var ok bool
		count, ok = checkedAdd(count, 1)
		if !ok {
			return 0, false
		}
	}
	return count, true
}

func verifyCharacterCountDeletes(previous value.Value, operands []int) (int, bool) {
	if !previous.Constant() || previous.Min < 0 || len(operands) == 0 || len(operands) > previous.Min {
		return 0, false
	}
	seen := make(map[int]struct{}, len(operands))
	for _, operand := range operands {
		if !characterCountIndex(operand, previous.Min) {
			return 0, false
		}
		if _, duplicate := seen[operand]; duplicate {
			return 0, false
		}
		seen[operand] = struct{}{}
	}
	return previous.Min - len(operands), true
}

func verifyCharacterCountPreserve(previous value.Value, operands []int) bool {
	return previous.Constant() && previous.Min >= 0 && len(operands) == 2 &&
		characterCountIndex(operands[0], previous.Min) && characterCountIndex(operands[1], previous.Min)
}

func verifyCharacterCountPickup(previous value.Value, operands []int) (int, bool) {
	if !previous.Constant() || previous.Min < 0 || len(operands) == 0 {
		return 0, false
	}
	seen := make(map[int]struct{}, len(operands))
	for _, operand := range operands {
		if !characterCountIndex(operand, previous.Min) {
			return 0, false
		}
		seen[operand] = struct{}{}
	}
	return len(seen), true
}

func characterCountAdd(previous value.Value, delta int) (int, bool) {
	if !previous.Constant() || previous.Min < 0 || delta <= 0 || previous.Min > math.MaxInt-delta {
		return 0, false
	}
	return previous.Min + delta, true
}

func characterCountIndex(index, count int) bool {
	return index >= 0 && index < count
}

func checkedAdd(left, right int) (int, bool) {
	if right > 0 && left > math.MaxInt-right || right < 0 && left < math.MinInt-right {
		return 0, false
	}
	return left + right, true
}
