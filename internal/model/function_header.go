package model

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

const FunctionArgumentOmittedError = "function argument cannot be omitted"
const FunctionDefaultMissingError = "function argument default cannot be empty"

func ParseFunctionHeader(line string) FunctionHeader {
	return ParseFunctionHeaderWithCase(line, false)
}

func ParseFunctionHeaderWithCase(line string, caseSensitive bool) FunctionHeader {
	return ParseFunctionHeaderWithPolicies(line, caseSensitive, caseSensitive)
}

func ParseFunctionHeaderWithPolicies(line string, variableCaseSensitive, functionCaseSensitive bool) FunctionHeader {
	variable := NameMatchFold
	function := NameMatchFold
	if variableCaseSensitive {
		variable = NameMatchExact
	}
	if functionCaseSensitive {
		function = NameMatchExact
	}
	return ParseFunctionHeaderWithNamePolicy(line, NamePolicy{Variables: variable, Functions: function, Labels: variable, Configured: true})
}

// ParseFunctionHeaderWithNamePolicy preserves the runtime's identifier
// comparer while retaining the legacy bool-based API above.
func ParseFunctionHeaderWithNamePolicy(line string, policy NamePolicy) FunctionHeader {
	start, ok := functionHeaderTail(line)
	if !ok {
		return FunctionHeader{}
	}
	tail := TrimSyntaxSpace(line[start:], DefaultSyntaxPolicy())
	header := FunctionHeader{}
	tail, subnamesOK := consumeFunctionSubnames(tail, &header)
	if !subnamesOK {
		return header
	}
	source, present, ok := functionArgumentSource(tail, &header)
	if !ok || !present {
		return header
	}
	header.HasSignature = true
	args := headerArguments(source)
	if len(args) == 0 {
		return header
	}
	header.Parameters = make([]FunctionParameter, len(args))
	for i, argument := range args {
		if TrimSyntaxSpace(argument, DefaultSyntaxPolicy()) == "" {
			header.Error = FunctionArgumentOmittedError
		}
		header.Parameters[i] = parseFunctionParameterWithNamePolicy(argument, policy)
		if equal := headerAssignmentEqual(argument); equal >= 0 && TrimSyntaxSpace(argument[equal+1:], DefaultSyntaxPolicy()) == "" {
			header.Error = FunctionDefaultMissingError
		}
	}
	return header
}

func FunctionHeaderArguments(line string) ([]string, bool) {
	start, ok := functionHeaderTail(line)
	if !ok {
		return nil, false
	}
	header := FunctionHeader{}
	tail, ok := consumeFunctionSubnames(TrimSyntaxSpace(line[start:], DefaultSyntaxPolicy()), &header)
	if !ok {
		return nil, false
	}
	source, present, ok := functionArgumentSource(tail, &header)
	if !ok || !present {
		return nil, false
	}
	return headerArguments(source), true
}

func headerArguments(source string) []string {
	if TrimSyntaxSpace(source, DefaultSyntaxPolicy()) == "" {
		return nil
	}
	args := headerSplitTopLevel(source)
	if strings.HasSuffix(TrimSyntaxSpace(source, DefaultSyntaxPolicy()), ",") && len(args) > 0 && TrimSyntaxSpace(args[len(args)-1], DefaultSyntaxPolicy()) == "" {
		args = args[:len(args)-1]
	}
	return args
}

func consumeFunctionSubnames(tail string, header *FunctionHeader) (string, bool) {
	if !strings.HasPrefix(tail, "[") {
		return tail, true
	}
	end := headerMatchingDelimiter(tail, 0, '[', ']')
	if end < 0 {
		header.Error = "function subname list is missing a closing bracket"
		return tail, false
	}
	if TrimSyntaxSpace(tail[1:end], DefaultSyntaxPolicy()) == "" {
		header.Error = "function subname list cannot be empty"
		return tail, false
	}
	subnames := headerSplitTopLevel(tail[1:end])
	if len(subnames) > 0 && TrimSyntaxSpace(subnames[len(subnames)-1], DefaultSyntaxPolicy()) == "" {
		subnames = subnames[:len(subnames)-1]
	}
	for _, subname := range subnames {
		if TrimSyntaxSpace(subname, DefaultSyntaxPolicy()) == "" {
			header.Error = "function subname cannot be omitted"
			return tail, false
		}
	}
	header.Subnames = make([]string, len(subnames))
	for i, subname := range subnames {
		header.Subnames[i] = TrimSyntaxSpace(subname, DefaultSyntaxPolicy())
	}
	header.HasSignature = true
	return TrimSyntaxSpace(tail[end+1:], DefaultSyntaxPolicy()), true
}

func functionArgumentSource(tail string, header *FunctionHeader) (string, bool, bool) {
	if tail == "" {
		return "", false, true
	}
	if strings.HasPrefix(tail, ",") {
		return tail[1:], true, true
	}
	if !strings.HasPrefix(tail, "(") {
		header.Error = "invalid function argument-list syntax"
		return "", false, false
	}
	end := headerMatchingDelimiter(tail, 0, '(', ')')
	if end < 0 {
		header.Error = "function argument list is missing a closing parenthesis"
		return "", false, false
	}
	if TrimSyntaxSpace(tail[end+1:], DefaultSyntaxPolicy()) != "" {
		header.Error = "unexpected source after function argument list"
		return "", false, false
	}
	return tail[1:end], true, true
}

func parseFunctionParameterWithNamePolicy(argument string, policy NamePolicy) FunctionParameter {
	parameter := FunctionParameter{}
	if equal := headerAssignmentEqual(argument); equal >= 0 {
		parameter.Optional = true
		parameter.Default = TrimSyntaxSpace(argument[equal+1:], DefaultSyntaxPolicy())
		argument = argument[:equal]
	}
	parameter.Indexed = strings.Contains(argument, ":")
	parameter.Term = headerNormalizeTermWithPolicy(argument, policy)
	if parameter.Term != "" && !strings.Contains(parameter.Term, ":") {
		parameter.Term += ":0"
	}
	base := TrimSyntaxSpace(argument, DefaultSyntaxPolicy())
	parameter.Assignable = headerAssignable(base)
	if colon := strings.IndexByte(base, ':'); colon >= 0 {
		base = base[:colon]
	}
	parameter.Name = normalizeHeaderWordWithPolicy(TrimSyntaxSpace(base, DefaultSyntaxPolicy()), false, policy)
	parameter.String = parameter.Name == "ARGS"
	parameter.TypeKnown = parameter.Name == "ARG" || parameter.Name == "ARGS"
	parameter.Optional = parameter.Optional || parameter.TypeKnown
	parameter.Default = TrimSyntaxSpace(parameter.Default, DefaultSyntaxPolicy())
	return parameter
}

func functionHeaderTail(source string) (int, bool) {
	at := 0
	next := func() (int, bool) {
		at = headerSkipSpace(source, at)
		if at >= len(source) || source[at] == ';' {
			return 0, false
		}
		start := at
		r, size := utf8.DecodeRuneInString(source[at:])
		if headerPunct(r) {
			at += size
			return at, true
		}
		for at < len(source) {
			r, size = utf8.DecodeRuneInString(source[at:])
			if IsSyntaxSpace(r) || r == ';' || r == '"' || headerPunct(r) {
				break
			}
			at += size
		}
		return at, at > start
	}
	if _, ok := next(); !ok {
		return 0, false
	}
	return next()
}

func headerSkipSpace(source string, at int) int {
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if !IsSyntaxSpace(r) {
			break
		}
		at += size
	}
	return at
}

func headerPunct(r rune) bool {
	return strings.ContainsRune("@:$[](),{}+-*/%!<>=&|?#", r)
}

func headerMatchingDelimiter(source string, start int, open, close byte) int {
	depth, quoted := 0, false
	for i := start; i < len(source); i++ {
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
		switch source[i] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func headerSplitTopLevel(source string) []string {
	out := make([]string, 0, 1)
	start := 0
	visitDeclarationCommas(source, func(at int) {
		out = append(out, source[start:at])
		start = at + 1
	})
	return append(out, source[start:])
}

func headerAssignmentEqual(source string) int {
	quoted, escaped := false, false
	for i := 0; i < len(source); i++ {
		if quoted {
			switch {
			case escaped:
				escaped = false
			case source[i] == '\\':
				escaped = true
			case source[i] == '"':
				quoted = false
			}
			continue
		}
		if source[i] == '"' {
			quoted = true
			continue
		}
		if source[i] != '=' || i+1 < len(source) && source[i+1] == '=' ||
			i > 0 && strings.ContainsRune("=!<>", rune(source[i-1])) {
			continue
		}
		return i
	}
	return -1
}

func headerNormalizeTermWithPolicy(source string, policy NamePolicy) string {
	var out strings.Builder
	for at := 0; at < len(source); {
		r, size := utf8.DecodeRuneInString(source[at:])
		if r == '"' {
			start := at
			at += size
			escaped := false
			for at < len(source) {
				r, size = utf8.DecodeRuneInString(source[at:])
				at += size
				if escaped {
					escaped = false
					continue
				}
				if r == '\\' {
					escaped = true
				} else if r == '"' {
					break
				}
			}
			out.WriteString(source[start:at])
			continue
		}
		if IsSyntaxSpace(r) {
			at += size
			continue
		}
		if headerTermWordRune(r) {
			start := at
			for at < len(source) {
				r, size = utf8.DecodeRuneInString(source[at:])
				if !headerTermWordRune(r) {
					break
				}
				at += size
			}
			word := source[start:at]
			next := at
			for next < len(source) {
				nextRune, nextSize := utf8.DecodeRuneInString(source[next:])
				if !IsSyntaxSpace(nextRune) {
					break
				}
				next += nextSize
			}
			functionCall := next < len(source) && source[next] == '('
			word = normalizeHeaderWordWithPolicy(word, functionCall, policy)
			out.WriteString(word)
			continue
		}
		out.WriteRune(r)
		at += size
	}
	return out.String()
}

func headerTermWordRune(r rune) bool {
	return !IsSyntaxSpace(r) && !strings.ContainsRune(":()[],{}+-*/%!<>=&|?#^~", r)
}

func normalizeHeaderWordWithPolicy(word string, functionCall bool, policy NamePolicy) string {
	if functionCall {
		if normalized, ok := policy.Normalize(NameFunctions, word); ok {
			return normalized
		}
		return word
	}
	if at := strings.IndexByte(word, '@'); at >= 0 {
		base, owner := word[:at], word[at+1:]
		if normalized, ok := policy.Normalize(NameVariables, base); ok {
			base = normalized
		}
		if normalized, ok := policy.Normalize(NameFunctions, owner); ok {
			owner = normalized
		}
		return base + "@" + owner
	}
	if normalized, ok := policy.Normalize(NameVariables, word); ok {
		return normalized
	}
	return word
}

func headerAssignable(source string) bool {
	if !headerAssignableBase(source) {
		return false
	}
	return scanHeaderAssignable(source)
}

func headerAssignableBase(source string) bool {
	if source == "" || source[0] == '"' {
		return false
	}
	base, _, _ := strings.Cut(source, ":")
	base = TrimSyntaxSpace(base, DefaultSyntaxPolicy())
	if base == "" {
		return false
	}
	_, err := strconv.Atoi(base)
	return err != nil
}

func scanHeaderAssignable(source string) bool {
	depth, quoted, indexed, escaped := 0, false, false, false
	for i, r := range source {
		if quoted {
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case r == '"':
				quoted = false
			}
			continue
		}
		if r == '"' {
			quoted = true
			continue
		}
		var ok bool
		depth, indexed, ok = headerAssignableRune(r, i, depth, indexed)
		if !ok {
			return false
		}
	}
	return depth == 0 && !quoted
}

func headerAssignableRune(r rune, at, depth int, indexed bool) (int, bool, bool) {
	switch r {
	case ':':
		return depth, indexed || depth == 0, true
	case '(', '[', '{':
		return depth + 1, indexed, depth != 0 || indexed
	case ')', ']', '}':
		return depth - 1, indexed, true
	case '+', '-', '*', '/', '%', '!', '<', '>', '=', '&', '|', '?', '#', ',':
		return depth, indexed, depth != 0
	default:
		return depth, indexed, depth != 0 || indexed || !IsSyntaxSpace(r) || at == 0
	}
}
