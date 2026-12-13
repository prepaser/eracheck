package model

import "strings"

func ParseDeclaration(source string) DeclarationSyntax {
	return ParseDeclarationWithPolicy(source, DefaultSyntaxPolicy())
}

func ParseDeclarationWithPolicy(source string, policy SyntaxPolicy) DeclarationSyntax {
	fields := NewWhitespaceFieldCursorWithPolicy(source, policy)
	command, _, end, ok := fields.Next()
	if !ok {
		return DeclarationSyntax{}
	}
	rawCommand := command
	caseSensitiveCommand := policy.CaseSensitive || policy.Markers == SourceMarkersLegacy && policy.CommandCaseSensitive
	if !caseSensitiveCommand {
		if policy.Markers == SourceMarkersModern {
			command = OrdinalIgnoreCaseFold(command)
		} else {
			command = strings.ToUpper(command)
		}
	}
	declaration := DeclarationSyntax{Command: command}
	if !caseSensitiveCommand && policy.Markers != SourceMarkersModern && command != OrdinalIgnoreCaseFold(rawCommand) {
		declaration.Ambiguous = true
	}
	if !caseSensitiveCommand && (command == "#DIMS" && rawCommand != "#DIMS" || command == "#LOCALSIZE" && rawCommand != "#LOCALSIZE") {
		switch policy.Markers {
		case SourceMarkersModern:
			if command == "#DIMS" {
				declaration.Command = "#DIM"
			} else {
				declaration.Command = "#LOCALSSIZE"
			}
		case SourceMarkersCommon, SourceMarkersNone:
			declaration.Ambiguous = true
		}
	}
	if command == "#LOCALSIZE" || command == "#LOCALSSIZE" {
		declaration.Recognized = true
		declaration.Size = TrimSyntaxSpace(source[end:], DefaultSyntaxPolicy())
		return declaration
	}
	if command != "#DIM" && command != "#DIMS" {
		return declaration
	}
	declaration.Recognized = true
	tail := TrimSyntaxSpace(source[end:], DefaultSyntaxPolicy())
	if equal := declarationAssignmentEqual(tail); equal >= 0 {
		declaration.HasInitializer = true
		declaration.InitializerSource = TrimSyntaxSpace(tail[equal+1:], DefaultSyntaxPolicy())
		declaration.InitializerCount = declarationPartCount(declaration.InitializerSource)
		tail = TrimSyntaxSpace(tail[:equal], DefaultSyntaxPolicy())
	}
	first, dimensions, count := declarationParts(tail)
	declaration.DimensionSource, declaration.DimensionCount = dimensions, count
	parseDeclarationFieldsWithPolicy(first, &declaration, policy)
	return declaration
}

func parseDeclarationFieldsWithPolicy(source string, declaration *DeclarationSyntax, policy SyntaxPolicy) {
	modifiers := NewWhitespaceFieldCursorWithPolicy(source, policy)
	seenName := false
	for {
		field, _, _, ok := modifiers.Next()
		if !ok {
			break
		}
		modifier, known := parseDeclarationModifierWithPolicy(field, policy)
		if known && !seenName && !policy.CaseSensitive && policy.Markers != SourceMarkersModern && LegacyFoldAmbiguous(field) {
			declaration.Ambiguous = true
		}
		if !known && !seenName && !policy.CaseSensitive && policy.Markers != SourceMarkersModern {
			if _, ambiguous := parseDeclarationModifierWithPolicy(strings.ToUpper(field), policy); ambiguous {
				declaration.Ambiguous = true
			}
		}
		if known && !seenName {
			if declaration.Has(modifier) {
				declaration.RepeatedModifiers |= modifier
			}
			declaration.Modifiers |= modifier
			continue
		}
		if seenName {
			declaration.UnexpectedSource = true
			continue
		}
		seenName = true
		declaration.Name = strings.Trim(field, "=,")
	}
}

func declarationParts(source string) (string, string, int) {
	firstEnd, commas := -1, 0
	visitDeclarationCommas(source, func(index int) {
		if firstEnd < 0 {
			firstEnd = index
		}
		commas++
	})
	if firstEnd < 0 {
		return source, "", 0
	}
	return source[:firstEnd], source[firstEnd+1:], commas
}

func declarationPartCount(source string) int {
	count := 1
	visitDeclarationCommas(source, func(int) { count++ })
	return count
}

func visitDeclarationCommas(source string, visit func(int)) {
	depth, quoted := 0, false
	for i := 0; i < len(source); i++ {
		if declarationEscape(source, i, quoted) {
			i++
			continue
		}
		if source[i] == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		var comma bool
		depth, comma = declarationDelimiter(source[i], depth)
		if comma && depth == 0 {
			visit(i)
		}
	}
}

func declarationEscape(source string, at int, quoted bool) bool {
	return quoted && source[at] == '\\' && at+1 < len(source)
}

func declarationDelimiter(ch byte, depth int) (int, bool) {
	switch ch {
	case '(', '[', '{':
		return depth + 1, false
	case ')', ']', '}':
		if depth > 0 {
			depth--
		}
		return depth, false
	case ',':
		return depth, true
	default:
		return depth, false
	}
}

func parseDeclarationModifierWithPolicy(source string, policy SyntaxPolicy) (DeclarationModifier, bool) {
	if !policy.CaseSensitive {
		source = OrdinalIgnoreCaseFold(source)
	}
	switch source {
	case "CONST":
		return DeclarationConst, true
	case "REF":
		return DeclarationRef, true
	case "DYNAMIC":
		return DeclarationDynamic, true
	case "STATIC":
		return DeclarationStatic, true
	case "GLOBAL":
		return DeclarationGlobal, true
	case "SAVEDATA":
		return DeclarationSaveData, true
	case "CHARADATA":
		return DeclarationCharaData, true
	default:
		return 0, false
	}
}

func declarationAssignmentEqual(source string) int {
	depth, quoted := 0, false
	for i := 0; i < len(source); i++ {
		if declarationEscape(source, i, quoted) {
			i++
			continue
		}
		if source[i] == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		depth, _ = declarationDelimiter(source[i], depth)
		if source[i] == '=' && declarationEqualAt(source, i, depth) {
			return i
		}
	}
	return -1
}

func declarationEqualAt(source string, at, depth int) bool {
	return depth == 0 && (at == 0 || source[at-1] != '=') && (at+1 == len(source) || source[at+1] != '=')
}
