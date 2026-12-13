package syntax

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// SignatureHeader parses a header without authenticating its source or name.
func SignatureHeader(header string) (string, string, bool) {
	if header == "" || header[0] != '@' {
		return "", "", false
	}
	name := TrimSpace(header[1:], policy.DefaultSyntaxPolicy())
	if open := strings.IndexByte(name, '('); open >= 0 {
		close := strings.LastIndexByte(name, ')')
		if close < open || TrimSpace(name[close+1:], policy.DefaultSyntaxPolicy()) != "" {
			return "", "", false
		}
		return TrimSpace(name[:open], policy.DefaultSyntaxPolicy()), name[open+1 : close], true
	}
	if comma := strings.IndexByte(name, ','); comma >= 0 {
		return TrimSpace(name[:comma], policy.DefaultSyntaxPolicy()), name[comma+1:], true
	}
	return name, "", true
}

func NormalizeParameterTarget(raw string, names policy.NamePolicy) string {
	source, _, _ := strings.Cut(strings.TrimSpace(raw), "=")
	source = strings.TrimSpace(source)
	if !names.Configured {
		return normalizeDefaultParameterTarget(source)
	}
	base, suffix, hasSuffix := strings.Cut(source, ":")
	base = strings.TrimSpace(base)
	if base == "" || strings.ContainsAny(base, " \t+-*/%()[]") {
		return ""
	}
	base, ok := names.Normalize(policy.NameVariables, base)
	if !ok {
		return ""
	}
	if !hasSuffix {
		suffix = "0"
	} else {
		index, err := strconv.Atoi(strings.TrimSpace(suffix))
		if err != nil || index < 0 {
			return ""
		}
		suffix = strconv.Itoa(index)
	}
	return base + ":" + suffix
}

func normalizeDefaultParameterTarget(source string) string {
	base, suffix, hasSuffix := strings.Cut(source, ":")
	fast := source != "" && !strings.Contains(suffix, ":") && base != "" && !(base[0] >= '0' && base[0] <= '9')
	for index := 0; fast && index < len(base); index++ {
		character := base[index]
		fast = character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_' || character == '@'
	}
	for index := 0; fast && hasSuffix && index < len(suffix); index++ {
		fast = suffix[index] >= '0' && suffix[index] <= '9'
	}
	if fast {
		if !hasSuffix {
			return strings.ToUpper(base) + ":0"
		}
		if suffix == "" {
			return ""
		}
		index, err := strconv.Atoi(suffix)
		if err != nil || index < 0 {
			return ""
		}
		return strings.ToUpper(base) + ":" + strconv.Itoa(index)
	}
	arena := NewArena()
	ref, ok := Parse(arena, source, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
	if !ok {
		return ""
	}
	node := ref.Node()
	switch node.Kind {
	case Identifier:
		return strings.ToUpper(ref.Symbol()) + ":0"
	case Array:
		if node.Count == 1 {
			index := ref.Arg(0).Node()
			if index.Kind == Integer && index.Value >= 0 {
				return strings.ToUpper(ref.Symbol()) + ":" + strconv.Itoa(index.Value)
			}
		}
	}
	return ""
}

func SignatureTargets(source string, names policy.NamePolicy) []string {
	if strings.TrimSpace(source) == "" {
		return nil
	}
	parts := SplitSourceTopLevel(source, ',')
	targets := make([]string, len(parts))
	for index, raw := range parts {
		targets[index] = NormalizeParameterTarget(raw, names)
	}
	return targets
}

func SignatureParameters(source string, names policy.NamePolicy) []string {
	targets := SignatureTargets(source, names)
	for index, target := range targets {
		targets[index], _, _ = strings.Cut(target, ":")
	}
	return targets
}

func SignatureParameterContracts(source string, names policy.NamePolicy) ([]string, []bool) {
	if strings.TrimSpace(source) == "" {
		return nil, nil
	}
	parts := SplitSourceTopLevel(source, ',')
	defaults := make([]string, len(parts))
	optional := make([]bool, len(parts))
	for index, raw := range parts {
		name := strings.TrimSpace(raw)
		if before, after, found := strings.Cut(name, "="); found {
			optional[index], defaults[index], name = true, strings.TrimSpace(after), before
		}
		parameter, _, _ := strings.Cut(NormalizeParameterTarget(name, names), ":")
		arg, _ := names.Normalize(policy.NameVariables, "ARG")
		args, _ := names.Normalize(policy.NameVariables, "ARGS")
		if parameter == arg || parameter == args {
			optional[index] = true
		}
	}
	return defaults, optional
}

func ExpressionCallCount(ref Ref) int {
	if !ref.Valid() {
		return 0
	}
	node, count := ref.Node(), 0
	if node.Kind == Call {
		count++
	}
	switch node.Kind {
	case Unary:
		count += ExpressionCallCount(ref.Child(node.Left))
	case Binary:
		count += ExpressionCallCount(ref.Child(node.Left)) + ExpressionCallCount(ref.Child(node.Right))
	case Conditional:
		count += ExpressionCallCount(ref.Child(node.Left)) + ExpressionCallCount(ref.Child(node.Right)) + ExpressionCallCount(ref.Child(node.Third))
	case Array, Call:
		for index := 0; index < int(node.Count); index++ {
			count += ExpressionCallCount(ref.Arg(index))
		}
	}
	return count
}

func DeclarationModifier(value string) bool {
	switch value {
	case "CONST", "REF", "DYNAMIC", "STATIC", "GLOBAL", "SAVEDATA", "CHARADATA":
		return true
	default:
		return false
	}
}
