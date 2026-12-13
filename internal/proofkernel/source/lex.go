package source

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func sourceTrimSpace(text string) string {
	return syntax.TrimSpace(text, policy.DefaultSyntaxPolicy())
}

func sourceCommand(text string) (string, string) {
	text = sourceTrimSpace(text)
	if text == "" {
		return "", ""
	}
	for end, character := range text {
		if syntax.SyntaxSpace(character, policy.DefaultSyntaxPolicy()) {
			return strings.ToUpper(text[:end]), sourceTrimSpace(text[end:])
		}
	}
	return strings.ToUpper(text), ""
}

func declarationFreeOutput(line Line) bool {
	if !line.DeclarationFree || !line.Active || !line.Ambiguous || line.ConditionalDepth != 0 {
		return false
	}
	text := strings.TrimLeft(line.Text, " \t")
	if strings.Contains(text, "[[") {
		return false
	}
	for _, command := range []string{"PRINTL", "PRINTV", "PRINTS", "PRINTSINGLEV"} {
		if strings.HasPrefix(text, command+" ") || strings.HasPrefix(text, command+"\t") {
			return true
		}
	}
	return false
}

func sourceSharpAmbiguous(text string) bool {
	text = sourceTrimSpace(text)
	command, _ := sourceCommand(text)
	switch command {
	case "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE":
		return !strings.HasPrefix(text, command)
	default:
		return false
	}
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}
