package source

import (
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func declarationCommand(text string) (string, string) {
	options := policy.DefaultSyntaxPolicy().Effective()
	text = syntax.TrimSpace(text, options)
	for index := 0; index < len(text); {
		r, size := utf8.DecodeRuneInString(text[index:])
		if r == '\u3000' && !options.AllowFullWidthSpace {
			return "", ""
		}
		switch r {
		case ' ', '\t', ',', ':', '\u3000':
			command := strings.ToUpper(text[:index])
			rest := text[index:]
			for len(rest) > 0 {
				character, length := utf8.DecodeRuneInString(rest)
				if character != ' ' && character != '\t' && character != ',' && character != ':' && character != '\u3000' {
					break
				}
				if character == '\u3000' && !options.AllowFullWidthSpace {
					return command, ""
				}
				rest = rest[length:]
			}
			return command, rest
		}
		index += size
	}
	return strings.ToUpper(text), ""
}

func forSourceConstKey(scope, name string) string      { return scope + "\x00" + name }
func sourceTopLevelEqual(text string) int              { return syntax.TopLevelEqual(text) }
func sourceSplitTopLevel(text string) ([]string, bool) { return syntax.SplitTopLevel(text) }

func constantInteger(text string, names policy.NamePolicy) (int, bool) {
	result, ok := sourceConstant(strings.TrimSpace(text), names)
	return result.Min, ok && result.Kind == value.Integer && result.Constant()
}

func ParseConstDeclaration(text string, policies ...policy.NamePolicy) (string, int, bool) {
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	return parseConstDeclaration(text, names)
}

func DeclarationName(text string, names policy.NamePolicy) string {
	return summaryDeclarationName(text, names)
}
