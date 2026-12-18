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

type builtinResolver func(string, []int) (int, bool)
type constantResolver func(string) (pkvalue.Value, bool)

type sourceDeclarationHead struct {
	name                                   string
	constant, global, characterData, other bool
}

func parseSourceDeclarationHead(source string, names pkpolicy.NamePolicy) (sourceDeclarationHead, bool) {
	fields := syntax.Fields(source, pkpolicy.DefaultSyntaxPolicy())
	if len(fields) == 0 {
		return sourceDeclarationHead{}, false
	}
	name, known := names.Normalize(pkpolicy.NameVariables, fields[len(fields)-1])
	if !known || name == "" {
		return sourceDeclarationHead{}, false
	}
	head := sourceDeclarationHead{name: name}
	for _, modifier := range fields[:len(fields)-1] {
		key, known := names.Normalize(pkpolicy.NameVariables, modifier)
		if !known {
			return sourceDeclarationHead{}, false
		}
		switch key {
		case "CONST":
			if head.constant {
				return sourceDeclarationHead{}, false
			}
			head.constant = true
		case "GLOBAL":
			head.global, head.other = true, true
		case "CHARADATA":
			head.global, head.characterData, head.other = true, true, true
		case "DYNAMIC", "STATIC", "SAVEDATA":
			head.other = true
		default:
			return sourceDeclarationHead{}, false
		}
	}
	return head, true
}

func sourceDeclarationsWithPolicy(file File, policy pkpolicy.NamePolicy, builtin builtinResolver, external constantResolver) []Declaration {
	parser := sourceParser{policy: policy}
	result := make([]Declaration, 0)
	scope := ""
	headerOpen, placementAmbiguous := false, false
	ownerLine := -1
	var ownerID uint64
	var ownerStart, ownerEnd uint32
	ownerDigest := ""
	localConstants := map[string]pkvalue.Value{}
	lookup := func(name string) (pkvalue.Value, bool) {
		if value, ok := localConstants[name]; ok {
			return value, value.Tracked()
		}
		if external == nil {
			return pkvalue.Unknown(), false
		}
		return external(name)
	}
	for index, line := range file.Lines {
		header, found := parser.Header(line, index)
		if found {
			headerOpen, placementAmbiguous = true, false
			ownerLine, ownerID, ownerStart, ownerEnd, ownerDigest = index, line.ID, line.Line, line.EndLine, TextDigest(line.Text)
			scope = header.Name
			if header.Ambiguous || header.Name == "" {
				scope = "\x00ambiguous"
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
		head, valid := parseSourceDeclarationHead(fields[0], policy)
		if !valid || scope == "\x00ambiguous" {
			continue
		}
		name, constant, characterData := head.name, head.constant, head.characterData
		global := scope == "" || head.global
		if scope != "" && !global {
			localConstants[name] = pkvalue.Unknown()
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
		dimensions, value, ok := sourceDeclarationValuesWithLookup(fields[1:], initializer, command == "#DIMS", policy, lookup, constant, builtin)
		if !ok {
			continue
		}
		scalarConstant := constant && value.Tracked() && !characterData
		if scalarConstant {
			declaration := newDeclaration(DeclarationConst, false)
			declaration.Value = value
			result = append(result, declaration)
			if !ambiguous && scope != "" && !global {
				localConstants[name] = value
			}
		}
		declaration := newDeclaration(DeclarationArray, true)
		declaration.Dimensions = dimensions
		result = append(result, declaration)
		if global {
			globalDeclaration := newDeclaration(DeclarationGlobal, true)
			if scalarConstant {
				globalDeclaration.Value = value
			} else {
				globalDeclaration.Dimensions = append([]int(nil), dimensions...)
			}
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

func sourceDeclarationValues(fields []string, initializer string, stringArray bool, policy pkpolicy.NamePolicy, constants map[string]int, constant bool, builtin builtinResolver) ([]int, pkvalue.Value, bool) {
	lookup := func(name string) (pkvalue.Value, bool) { n, ok := constants[name]; return pkvalue.Constant(n), ok }
	return sourceDeclarationValuesWithLookup(fields, initializer, stringArray, policy, lookup, constant, builtin)
}

func sourceDeclarationValuesWithLookup(fields []string, initializer string, stringArray bool, policy pkpolicy.NamePolicy, lookup constantResolver, constant bool, builtin builtinResolver) ([]int, pkvalue.Value, bool) {
	dimensions := make([]int, len(fields))
	for index, field := range fields {
		value, ok := sourceConstantWithLookup(field, policy, lookup, builtin)
		if !ok || !value.Constant() || value.Min <= 0 {
			return nil, pkvalue.Unknown(), false
		}
		dimensions[index] = value.Min
	}
	if initializer == "" {
		if len(dimensions) == 0 {
			dimensions = []int{1}
		}
		return dimensions, pkvalue.Unknown(), !constant
	}
	values := splitTopLevel(initializer, ',')
	if len(values) > 1 && values[len(values)-1] == "" {
		values = values[:len(values)-1]
	}
	if len(dimensions) == 0 {
		dimensions = []int{len(values)}
	}
	if len(dimensions) != 1 || len(values) > dimensions[0] || constant && len(values) != dimensions[0] {
		return nil, pkvalue.Unknown(), false
	}
	var scalar pkvalue.Value
	for _, source := range values {
		value, ok := sourceConstantWithLookup(source, policy, lookup, builtin)
		if !ok || stringArray != (value.Kind == pkvalue.StringKind) || !stringArray && !value.Constant() {
			return nil, pkvalue.Unknown(), false
		}
		if dimensions[0] == 1 {
			scalar = value
		}
	}
	return dimensions, scalar, true
}

func sourceConstant(expression string, policy pkpolicy.NamePolicy) (pkvalue.Value, bool) {
	return sourceConstantWithConstants(expression, policy, nil, nil)
}

func sourceConstantWithConstants(expression string, policy pkpolicy.NamePolicy, constants map[string]int, builtin builtinResolver) (pkvalue.Value, bool) {
	lookup := func(name string) (pkvalue.Value, bool) { n, ok := constants[name]; return pkvalue.Constant(n), ok }
	return sourceConstantWithLookup(expression, policy, lookup, builtin)
}

func sourceConstantWithLookup(expression string, policy pkpolicy.NamePolicy, lookup constantResolver, builtin builtinResolver) (pkvalue.Value, bool) {
	arena := syntax.NewArena()
	ref, parsed := syntax.Parse(arena, expression, policy, pkpolicy.DefaultSyntaxPolicy())
	if !parsed {
		return pkvalue.Unknown(), false
	}
	var resolve func(syntax.Ref) (pkvalue.Value, bool)
	resolve = func(term syntax.Ref) (pkvalue.Value, bool) {
		switch term.Kind() {
		case syntax.Identifier:
			name, known := policy.Normalize(pkpolicy.NameVariables, term.Symbol())
			v, ok := lookup(name)
			return v, known && ok
		case syntax.Call:
			if builtin == nil {
				return pkvalue.Unknown(), false
			}
			args := make([]int, term.Node().Count)
			for i := range args {
				v := syntax.EvaluateResolved(term.Arg(i), resolve)
				if v.State != syntax.ConstantKnown || !v.Value.Constant() {
					return pkvalue.Unknown(), false
				}
				args[i] = v.Value.Min
			}
			n, ok := builtin(term.Symbol(), args)
			return pkvalue.Constant(n), ok
		}
		return pkvalue.Unknown(), false
	}
	result := syntax.EvaluateResolved(ref, resolve)
	return result.Value, result.State == syntax.ConstantKnown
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
