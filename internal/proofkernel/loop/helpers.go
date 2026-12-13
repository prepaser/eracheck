package loop

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func newExecutionArena(names policy.NamePolicy) *syntax.Arena {
	arena := syntax.NewArena()
	arena.SetPolicy(names)
	return arena
}

func parseExpressionIn(arena *syntax.Arena, text string) (syntax.Ref, bool) {
	return syntax.ParseIn(arena, text)
}

func withExpression(text string, use func(syntax.Ref) bool) bool {
	return withExpressionPolicy(text, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy(), use)
}

func withExpressionPolicy(text string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy, use func(syntax.Ref) bool) bool {
	ref, ok := syntax.Parse(syntax.NewArena(), text, names, syntaxPolicy)
	return ok && use(ref)
}

func evalSourceConstant(ref syntax.Ref) (value.Value, bool) {
	if !ref.Valid() {
		return value.Unknown(), false
	}
	result, state := syntax.EvaluateConstant(ref, nil, ref.Policy())
	return result, state == syntax.ConstantKnown
}

func sourceCommand(text string) (string, string) {
	return cfg.CommandWithPolicy(text, policy.DefaultSyntaxPolicy())
}

func sourceForHeader(text string) ([4]string, bool) {
	return syntax.ForHeader(text, policy.DefaultSyntaxPolicy())
}

func sourceNext(text string) bool { return syntax.IsNext(text, policy.DefaultSyntaxPolicy()) }

func sourceForBounds(start, end, step int) (int, int, bool) {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return 0, 0, false
	}
	last, ok := sourceCheckedForLast(start, end, step)
	if step > 0 {
		return start, last, ok
	}
	return last, start, ok
}

func sourceCheckedForLast(start, end, step int) (int, bool) {
	if step > 0 {
		endMinusOne, ok := value.CheckedSub(end, 1)
		if !ok {
			return 0, false
		}
		delta, ok := value.CheckedSub(endMinusOne, start)
		if !ok || delta < 0 {
			return 0, false
		}
		distance, ok := value.CheckedMul(delta/step, step)
		if !ok {
			return 0, false
		}
		return value.CheckedAdd(start, distance)
	}
	if step == math.MinInt {
		return 0, false
	}
	startMinusOne, ok := value.CheckedSub(start, 1)
	if !ok {
		return 0, false
	}
	delta, ok := value.CheckedSub(startMinusOne, end)
	if !ok || delta < 0 {
		return 0, false
	}
	distance, ok := value.CheckedMul(delta/(-step), step)
	if !ok {
		return 0, false
	}
	return value.CheckedAdd(start, distance)
}

func sourceCheckedAdd(left, right int) (int, bool) { return value.CheckedAdd(left, right) }
func sourceCheckedSub(left, right int) (int, bool) { return value.CheckedSub(left, right) }

func sourceForCounterHeaderWithPolicy(text, counter string, names policy.NamePolicy, syntaxes ...policy.SyntaxPolicy) bool {
	syntaxPolicy := policy.DefaultSyntaxPolicy()
	if len(syntaxes) != 0 {
		syntaxPolicy = syntaxes[0]
	}
	if names.Equal(policy.NameVariables, text, counter) {
		return true
	}
	return withExpressionPolicy(text, names, syntaxPolicy, func(ref syntax.Ref) bool {
		node := ref.Node()
		return node.Kind == syntax.Array && node.Count == 1 && names.Equal(policy.NameVariables, ref.Symbol(), counter) && ref.Arg(0).Kind() == syntax.Integer && ref.Arg(0).Value() == 0
	})
}

func sourceIsAssignment(text string) bool {
	_, _, _, ok := syntax.AssignmentParts(text, policy.DefaultSyntaxPolicy())
	return ok
}

func sourceAssignmentParts(text string) (string, string, string, bool) {
	return syntax.AssignmentParts(text, policy.DefaultSyntaxPolicy())
}

func sourceWritesCounter(text, counter string, policies ...policy.NamePolicy) bool {
	text = strings.TrimSpace(text)
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	if len(text) < len(counter) || !names.Equal(policy.NameVariables, text[:len(counter)], counter) {
		return false
	}
	rest := strings.TrimSpace(text[len(counter):])
	if rest == "" || rest[0] == ':' || rest[0] == '(' || rest[0] == '[' {
		return false
	}
	return strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "+=") || strings.HasPrefix(rest, "-=") || strings.HasPrefix(rest, "++") || strings.HasPrefix(rest, "--")
}

func sourceCounterAliasCommand(text string) bool {
	command, _ := sourceCommand(text)
	return command == "REF" || command == "REFBYNAME"
}

func sourceIsRefDeclaration(text string) bool {
	command, rest := sourceCommand(text)
	if command != "#DIM" && command != "#DIMS" {
		return false
	}
	fields := strings.Fields(strings.SplitN(rest, ",", 2)[0])
	for _, field := range fields[:max(0, len(fields)-1)] {
		if strings.ToUpper(strings.TrimSpace(field)) == "REF" {
			return true
		}
	}
	return false
}

func counterSpecificCallCommand(command string) bool {
	switch command {
	case "CALL", "CALLF", "TRYCALL", "TRYCALLF", "TRYCCALL", "CALLFORM", "CALLFORMF", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM":
		return true
	}
	return false
}

func splitSourceTopLevel(text string, separator byte) []string {
	return syntax.SplitSourceTopLevel(text, separator)
}

func sourceCallNames(text string) []string {
	return syntax.CallNames(text, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
}

func sourceDigest(text string) string {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}

func certifiesArrayDeclarationWithPolicy(w source.ArrayDeclarationWitness, names policy.NamePolicy) bool {
	if w.Source == "" || w.File == "" || w.Line <= 0 || w.Digest != sourceDigest(w.Source) || w.CharacterData || source.DeclarationIsCharacterData(w.Source) {
		return false
	}
	if w.SourceAuthority != nil && !w.SourceAuthority.Valid(w) {
		return false
	}
	name, dimensions, stringArray, ok := source.ArrayDeclarationWithEvidenceType(w.Source, w.DimensionEvidence, names)
	if declared := source.DeclarationName(w.Source, names); declared != "" {
		name = declared
	}
	provided := w.Dimensions
	if len(provided) == 0 && w.Dimension == 1 {
		provided = []int{w.Size}
	}
	return ok && names.Equal(policy.NameVariables, name, w.Name) && len(dimensions) == 1 && w.Dimension == 1 && w.Size > 0 && w.String == stringArray && len(provided) == 1 && provided[0] == dimensions[0]
}

func sourceEagerRangeExpression(ref syntax.Ref) bool {
	if !ref.Valid() {
		return false
	}
	node := ref.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		return ref.Symbol() != "++" && ref.Symbol() != "--" && ref.Symbol() != "++post" && ref.Symbol() != "--post" && sourceEagerRangeExpression(ref.Child(node.Left))
	case syntax.Binary:
		if contracts.BinaryFor(ref.Symbol()).Lazy {
			return false
		}
		if ref.Symbol() == "/" || ref.Symbol() == "%" {
			v, ok := evalSourceConstant(ref)
			return ok && v.Constant()
		}
		return sourceEagerRangeExpression(ref.Child(node.Left)) && sourceEagerRangeExpression(ref.Child(node.Right))
	case syntax.Array, syntax.Call:
		for i := 0; i < int(node.Count); i++ {
			if !sourceEagerRangeExpression(ref.Arg(i)) {
				return false
			}
		}
		return node.Kind == syntax.Array
	}
	return false
}

func sourceStraightForBody(body []string, counter, array string, policies ...policy.NamePolicy) bool {
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	accesses := 0
	var visit func(syntax.Ref) bool
	visit = func(ref syntax.Ref) bool {
		node := ref.Node()
		if node.Kind == syntax.Array {
			accesses++
			if accesses > 1 || !names.Equal(policy.NameVariables, ref.Symbol(), array) {
				return false
			}
			for i := 0; i < int(node.Count); i++ {
				if !visit(ref.Arg(i)) {
					return false
				}
			}
		}
		switch node.Kind {
		case syntax.Unary:
			return visit(ref.Child(node.Left))
		case syntax.Binary:
			return visit(ref.Child(node.Left)) && visit(ref.Child(node.Right))
		}
		return true
	}
	total := func(ref syntax.Ref) bool { return sourceEagerRangeExpression(ref) && visit(ref) }
	for _, text := range body {
		if sourceIsAssignment(text) {
			left, right, _, ok := sourceAssignmentParts(text)
			if !ok || sourceWritesCounter(text, counter, names) || !withExpressionPolicy(left, names, policy.DefaultSyntaxPolicy(), func(ref syntax.Ref) bool { return ref.Kind() == syntax.Array && total(ref) }) || !withExpressionPolicy(right, names, policy.DefaultSyntaxPolicy(), total) {
				return false
			}
			continue
		}
		command, operands := sourceCommand(strings.TrimSpace(text))
		switch command {
		case "", "PRINT", "PRINTL":
		case "PRINTS":
			if !withExpression(operands, total) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func runtimePlainPrint(command string) bool {
	if !strings.HasPrefix(command, "PRINT") {
		return false
	}
	switch strings.TrimPrefix(command, "PRINT") {
	case "", "L", "W", "K", "KL", "KW", "D", "DL", "DW", "C", "LC", "CK", "LCK", "CD", "LCD", "PLAIN":
		return true
	}
	return false
}

func runtimeFormattedOutput(command string) bool {
	command = strings.ToUpper(strings.TrimSpace(command))
	return strings.HasPrefix(command, "PRINTFORM") && !strings.HasPrefix(command, "PRINTFORMS")
}

func sourceContainsEvaluatedFormat(text string) bool {
	for i := 0; i < len(text); i++ {
		if !strings.HasPrefix(text[i:], `@"`) {
			continue
		}
		for i += 2; i < len(text); i++ {
			switch text[i] {
			case '*', '+', '=', '/', '$':
				if i+2 < len(text) && text[i+1] == text[i] && text[i+2] == text[i] {
					return true
				}
			case '\\':
				if i+1 >= len(text) || text[i+1] == '@' {
					return true
				}
				i++
			case '"':
				goto next
			case '{', '%', '\r', '\n', 0:
				return true
			}
		}
		return true
	next:
	}
	return false
}
