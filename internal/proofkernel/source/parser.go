package source

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type sourceParser struct{ policy pkpolicy.NamePolicy }

func (p sourceParser) Header(line Line, index int) (Header, bool) {
	text := sourceTrimSpace(line.Text)
	if !line.Active || text == "" || text[0] != '@' {
		return Header{}, false
	}
	header := Header{Index: index, ID: line.ID, Line: line.Line, EndLine: line.EndLine, Text: line.Text, Ambiguous: line.Ambiguous || line.ConditionalDepth != 0 || line.ID == 0}
	body := sourceTrimSpace(strings.TrimPrefix(text, "@"))
	nameEnd := len(body)
	for index, character := range body {
		if character == '(' || character == ',' || syntax.SyntaxSpace(character, pkpolicy.DefaultSyntaxPolicy()) {
			nameEnd = index
			break
		}
	}
	if nameEnd == 0 {
		return header, true
	}
	name, ok := p.policy.NormalizeDefinition(pkpolicy.NameFunctions, body[:nameEnd])
	if ok {
		header.Name = name
	} else {
		header.Possible = p.policy.DefinitionAliases(body[:nameEnd])
		header.Ambiguous = true
	}
	return header, true
}

func (p sourceParser) RequiresID(line Line) bool {
	if !line.Active {
		return false
	}
	text := sourceTrimSpace(line.Text)
	if text == "" {
		return false
	}
	if text[0] == '@' {
		return true
	}
	command, _ := sourceCommand(text)
	switch command {
	case "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE":
		return true
	default:
		return false
	}
}

func sourceDeclarationsWithPolicy(file File, policy pkpolicy.NamePolicy) []Declaration {
	parser := sourceParser{policy: policy}
	result := make([]Declaration, 0)
	scope := ""
	headerOpen, placementAmbiguous := false, false
	ownerLine := -1
	var ownerID uint64
	var ownerStart, ownerEnd uint32
	ownerDigest := ""
	globalConstants := map[string]int{}
	knownConstants := map[string]int{}
	localConstants := map[string]struct{}{}
	for index, line := range file.Lines {
		header, found := parser.Header(line, index)
		if found {
			headerOpen, placementAmbiguous = true, false
			ownerLine, ownerID, ownerStart, ownerEnd, ownerDigest = index, line.ID, line.Line, line.EndLine, TextDigest(line.Text)
			scope = header.Name
			if header.Ambiguous || header.Name == "" {
				scope = "\x00ambiguous"
			}
			for name := range localConstants {
				if value, ok := globalConstants[name]; ok {
					knownConstants[name] = value
				} else {
					delete(knownConstants, name)
				}
			}
			clear(localConstants)
			continue
		}
		if !line.Active && !line.Ambiguous {
			continue
		}
		command, rest := sourceCommand(line.Text)
		if scope != "" && command != "" && !strings.HasPrefix(command, ";") && !strings.HasPrefix(command, "#") && !strings.HasPrefix(command, "[") {
			if declarationFreeOutput(line) {
				headerOpen = false
			} else if line.Ambiguous || !line.Active || line.ConditionalDepth != 0 {
				placementAmbiguous = true
			} else {
				headerOpen = false
			}
		}
		if !line.Active || scope != "" && !headerOpen || scope == "" && !strings.HasSuffix(strings.ToLower(file.Identity), ".erh") {
			continue
		}
		if command == "#LOCALSIZE" || command == "#LOCALSSIZE" {
			sharpAmbiguous := sourceSharpAmbiguous(line.Text)
			name, dimensions, stringType, ok := sourceLocalSizeDeclaration(command, rest)
			name, nameOK := policy.Normalize(pkpolicy.NameVariables, name)
			if !nameOK || name == "" || scope == "\x00ambiguous" {
				continue
			}
			declaration := Declaration{
				Kind: DeclarationArray, File: file.Identity, Index: index, Line: int(line.Line), EndLine: line.EndLine, ID: line.ID,
				OwnerLine: ownerLine, OwnerID: ownerID, OwnerSourceLine: ownerStart, OwnerEndLine: ownerEnd, OwnerDigest: ownerDigest,
				Scope: scope, Name: name, Source: line.Text, Digest: TextDigest(line.Text), Dimensions: dimensions, StringType: stringType,
				Ambiguous: sharpAmbiguous || !ok || placementAmbiguous || line.Ambiguous || line.ConditionalDepth != 0,
			}
			result = append(result, declaration)
			if sharpAmbiguous && command == "#LOCALSIZE" {
				declaration.Name, declaration.StringType = "LOCALS", true
				declaration.Name, _ = policy.Normalize(pkpolicy.NameVariables, declaration.Name)
				result = append(result, declaration)
			}
			continue
		}
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		before, initializer := splitTopLevelEqual(rest)
		fields := splitTopLevel(before, ',')
		if len(fields) == 0 {
			continue
		}
		head := syntax.Fields(fields[0], pkpolicy.DefaultSyntaxPolicy())
		if len(head) == 0 {
			continue
		}
		name := head[len(head)-1]
		constant, global, characterData := false, scope == "", false
		valid := true
		for _, modifier := range head[:len(head)-1] {
			switch strings.ToUpper(modifier) {
			case "CONST":
				if constant {
					valid = false
				}
				constant = true
			case "GLOBAL":
				global = true
			case "CHARADATA":
				global, characterData = true, true
			case "DYNAMIC", "STATIC", "SAVEDATA":
				// Storage modifiers do not change declaration shape.
			default:
				valid = false
			}
		}
		name, nameOK := policy.Normalize(pkpolicy.NameVariables, name)
		if !valid || !nameOK || name == "" || scope == "\x00ambiguous" {
			continue
		}
		ambiguous := sourceSharpAmbiguous(line.Text) || placementAmbiguous || line.Ambiguous || line.ConditionalDepth != 0
		newDeclaration := func(kind DeclarationKind, physicalLine bool) Declaration {
			declarationLine := index
			if physicalLine {
				declarationLine = int(line.Line)
			}
			return Declaration{Kind: kind, File: file.Identity, Index: index, Line: declarationLine, EndLine: line.EndLine, ID: line.ID,
				OwnerLine: ownerLine, OwnerID: ownerID, OwnerSourceLine: ownerStart, OwnerEndLine: ownerEnd, OwnerDigest: ownerDigest,
				Scope: scope, Name: name, Source: line.Text, Digest: TextDigest(line.Text), StringType: command == "#DIMS", CharacterData: characterData, Ambiguous: ambiguous}
		}
		if sourceSharpAmbiguous(line.Text) {
			result = append(result, newDeclaration(DeclarationArray, true))
			if global {
				result = append(result, newDeclaration(DeclarationGlobal, true))
			}
			continue
		}
		if constant && initializer != "" && len(fields) == 1 {
			value, ok := sourceConstantWithConstants(sourceTrimSpace(initializer), policy, knownConstants)
			if ok && (command == "#DIMS") == (value.Kind == pkvalue.StringKind) {
				declaration := newDeclaration(DeclarationConst, false)
				declaration.Value = value
				result = append(result, declaration)
				if !ambiguous && value.Kind == pkvalue.Integer && value.Constant() {
					if scope == "" {
						globalConstants[name] = value.Min
					} else {
						localConstants[name] = struct{}{}
					}
					knownConstants[name] = value.Min
				}
				arrayDeclaration := newDeclaration(DeclarationArray, true)
				arrayDeclaration.Dimensions = []int{1}
				result = append(result, arrayDeclaration)
				if global {
					globalDeclaration := newDeclaration(DeclarationGlobal, true)
					globalDeclaration.Value = value
					result = append(result, globalDeclaration)
				}
				continue
			}
		}
		dimensions, ok := sourceDeclarationDimensions(fields[1:], initializer, command == "#DIMS", policy, knownConstants, constant)
		if !ok {
			continue
		}
		declaration := newDeclaration(DeclarationArray, true)
		declaration.Dimensions = dimensions
		result = append(result, declaration)
		if global {
			globalDeclaration := newDeclaration(DeclarationGlobal, true)
			globalDeclaration.Dimensions = append([]int(nil), dimensions...)
			result = append(result, globalDeclaration)
		}
	}
	return result
}

func sourceLocalSizeDeclaration(command, rest string) (string, []int, bool, bool) {
	name, stringType := "LOCAL", false
	if command == "#LOCALSSIZE" {
		name, stringType = "LOCALS", true
	}
	size, err := strconv.Atoi(sourceTrimSpace(rest))
	if err != nil || size <= 0 {
		return name, nil, stringType, false
	}
	return name, []int{size}, stringType, true
}

func sourceDeclarationDimensions(fields []string, initializer string, stringArray bool, policy pkpolicy.NamePolicy, constants map[string]int, constant bool) ([]int, bool) {
	if len(fields) == 0 {
		if initializer == "" {
			if constant {
				return nil, false
			}
			return []int{1}, true
		}
		values := splitTopLevel(initializer, ',')
		if len(values) == 0 {
			return nil, false
		}
		for _, valueSource := range values {
			value, ok := sourceConstantWithConstants(sourceTrimSpace(valueSource), policy, constants)
			if !ok || stringArray != (value.Kind == pkvalue.StringKind) || !stringArray && (value.Kind != pkvalue.Integer || !value.Constant()) {
				return nil, false
			}
		}
		return []int{len(values)}, true
	}
	dimensions := make([]int, len(fields))
	for index, field := range fields {
		value, ok := sourceConstantWithConstants(sourceTrimSpace(field), policy, constants)
		if !ok || value.Kind != pkvalue.Integer || !value.Constant() || value.Min <= 0 {
			return nil, false
		}
		dimensions[index] = value.Min
	}
	if initializer == "" {
		return dimensions, true
	}
	if len(dimensions) != 1 {
		return nil, false
	}
	values := splitTopLevel(initializer, ',')
	if len(values) == 0 || len(values) > dimensions[0] || constant && len(values) != dimensions[0] {
		return nil, false
	}
	for _, valueSource := range values {
		value, ok := sourceConstantWithConstants(sourceTrimSpace(valueSource), policy, constants)
		if !ok || stringArray != (value.Kind == pkvalue.StringKind) || !stringArray && (value.Kind != pkvalue.Integer || !value.Constant()) {
			return nil, false
		}
	}
	return dimensions, true
}

func sourceConstant(expression string, policy pkpolicy.NamePolicy) (pkvalue.Value, bool) {
	return sourceConstantWithConstants(expression, policy, nil)
}

func sourceConstantWithConstants(expression string, policy pkpolicy.NamePolicy, constants map[string]int) (pkvalue.Value, bool) {
	arena := syntax.NewArena()
	ref, parsed := syntax.Parse(arena, expression, policy, pkpolicy.DefaultSyntaxPolicy())
	if !parsed {
		return pkvalue.Unknown(), false
	}
	result, state := syntax.EvaluateConstant(ref, constants, policy)
	return result, state == syntax.ConstantKnown
}

func splitTopLevelEqual(source string) (string, string) {
	depth, quote, escaped := 0, false, false
	for index, character := range source {
		if quote {
			if escaped {
				escaped = false
			} else if character == '\\' {
				escaped = true
			} else if character == '"' {
				quote = false
			}
			continue
		}
		switch character {
		case '"':
			quote = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				return source[:index], sourceTrimSpace(source[index+1:])
			}
		}
	}
	return source, ""
}

func splitTopLevel(source string, separator rune) []string {
	depth, quote, escaped, start := 0, false, false, 0
	result := make([]string, 0, 2)
	for index, character := range source {
		if quote {
			if escaped {
				escaped = false
			} else if character == '\\' {
				escaped = true
			} else if character == '"' {
				quote = false
			}
			continue
		}
		switch character {
		case '"':
			quote = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if character == separator && depth == 0 {
				result = append(result, sourceTrimSpace(source[start:index]))
				start = index + 1
			}
		}
	}
	return append(result, sourceTrimSpace(source[start:]))
}

func TextDigest(text string) string {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}
