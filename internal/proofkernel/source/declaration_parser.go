package source

import (
	"strconv"
	"strings"
	"unicode"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func sourceArrayDeclarationWithEvidenceType(source string, evidence []ConstDeclarationEvidence, policies ...pkpolicy.NamePolicy) (string, []int, bool, bool) {
	names := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	source = syntax.TrimSpace(source, pkpolicy.DefaultSyntaxPolicy())
	if sourceSharpAmbiguous(source) {
		return "", nil, false, false
	}
	upper := key(source)
	stringArray := false
	if strings.HasPrefix(upper, "#LOCALSIZE") {
		size, err := strconv.Atoi(syntax.TrimSpace(source[len("#LOCALSIZE"):], pkpolicy.DefaultSyntaxPolicy()))
		return "LOCAL", []int{size}, false, err == nil && size > 0
	}
	if strings.HasPrefix(upper, "#LOCALSSIZE") {
		size, err := strconv.Atoi(syntax.TrimSpace(source[len("#LOCALSSIZE"):], pkpolicy.DefaultSyntaxPolicy()))
		return "LOCALS", []int{size}, true, err == nil && size > 0
	}
	commandEnd := 4
	if strings.HasPrefix(upper, "#DIMS") && syntax.SyntaxSpaceAt(source, 5, pkpolicy.DefaultSyntaxPolicy()) {
		stringArray, commandEnd = true, 5
	} else if !strings.HasPrefix(upper, "#DIM") || len(source) > 4 && unicode.IsLetter(rune(source[4])) {
		return "", nil, false, false
	}
	rest := syntax.TrimSpace(source[commandEnd:], pkpolicy.DefaultSyntaxPolicy())
	equal := syntax.TopLevelEqual(rest)
	head, initializer := rest, ""
	if equal >= 0 {
		head, initializer = syntax.TrimSpace(rest[:equal], pkpolicy.DefaultSyntaxPolicy()), syntax.TrimSpace(rest[equal+1:], pkpolicy.DefaultSyntaxPolicy())
		if initializer == "" {
			return "", nil, false, false
		}
	}
	parts, ok := sourceSplitTopLevel(head)
	if !ok || len(parts) == 0 || len(parts) > 4 {
		return "", nil, false, false
	}
	fields := syntax.Fields(syntax.TrimSpace(parts[0], pkpolicy.DefaultSyntaxPolicy()), pkpolicy.DefaultSyntaxPolicy())
	isConst := false
	for len(fields) > 1 && syntax.DeclarationModifier(key(fields[0])) {
		if key(fields[0]) == "REF" {
			return "", nil, false, false
		}
		isConst = isConst || key(fields[0]) == "CONST"
		fields = fields[1:]
	}
	if len(fields) != 1 {
		return "", nil, false, false
	}
	dimensionSources := parts[1:]
	constants, valid := sourceConstEvidence(evidence, policies...)
	if !valid {
		return "", nil, false, false
	}
	if len(dimensionSources) == 0 {
		if initializer == "" {
			return fields[0], []int{1}, stringArray, true
		}
		values, valid := sourceSplitTopLevel(initializer)
		if !valid || len(values) == 0 {
			return "", nil, false, false
		}
		for _, value := range values {
			if !sourceInitializerValue(value, constants, stringArray, names) {
				return "", nil, false, false
			}
		}
		return fields[0], []int{len(values)}, stringArray, true
	}
	dimensions := make([]int, len(dimensionSources))
	for index, part := range dimensionSources {
		size, valid := sourceDimensionValue(part, constants, names)
		if !valid || size <= 0 {
			return "", nil, false, false
		}
		dimensions[index] = size
	}
	if initializer != "" {
		if len(dimensionSources) != 1 {
			return "", nil, false, false
		}
		values, valid := sourceSplitTopLevel(initializer)
		if !valid || len(values) == 0 || len(values) > dimensions[0] {
			return "", nil, false, false
		}
		for _, value := range values {
			if !sourceInitializerValue(value, constants, stringArray, names) {
				return "", nil, false, false
			}
		}
		if isConst && len(values) != dimensions[0] {
			return "", nil, false, false
		}
	}
	return fields[0], dimensions, stringArray, true
}

func sourceConstEvidence(evidence []ConstDeclarationEvidence, policies ...pkpolicy.NamePolicy) (map[string]int, bool) {
	names := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	if len(evidence) == 0 {
		return map[string]int{}, true
	}
	values := make(map[string]int, len(evidence))
	for _, item := range evidence {
		name, value, parsed := parseConstDeclaration(item.Source, names)
		expected, ok := names.Normalize(pkpolicy.NameVariables, item.Name)
		if !parsed || !ok || name != expected || value != item.Value || item.Identity == "" || item.SHA256 != TextDigest(item.Source) {
			return nil, false
		}
		if _, duplicate := values[name]; duplicate {
			return nil, false
		}
		values[name] = item.Value
	}
	return values, true
}

func sourceDimensionValue(source string, constants map[string]int, policies ...pkpolicy.NamePolicy) (int, bool) {
	names := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	result, ok := sourceConstantWithConstants(strings.TrimSpace(source), names, constants, nil)
	return result.Min, ok && result.Kind == value.Integer && result.Constant()
}

func sourceInitializerValue(source string, constants map[string]int, stringArray bool, names pkpolicy.NamePolicy) bool {
	result, ok := sourceConstantWithConstants(strings.TrimSpace(source), names, constants, nil)
	return ok && (stringArray && result.Kind == value.StringKind || !stringArray && result.Kind == value.Integer)
}

func ArrayDeclarationWithEvidenceType(source string, evidence []ConstDeclarationEvidence, policies ...pkpolicy.NamePolicy) (string, []int, bool, bool) {
	names := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	return sourceArrayDeclarationWithEvidenceType(source, evidence, names)
}
func DeclarationIsCharacterData(source string) bool {
	return sourceDeclarationIsCharacterData(source)
}
