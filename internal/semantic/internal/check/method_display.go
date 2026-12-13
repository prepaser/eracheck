package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinPath(ref model.ExpressionReference, name string) {
	index := -1
	switch name {
	case "ENUMFILES", "EXISTFILE", "LOADTEXT":
		index = 0
	case "SAVETEXT":
		index = 1
	}
	if value, known := methodString(ref, index); index >= 0 && known && invalidMethodPath(value) {
		a.methodIssue(ref, "ERA214", fmt.Sprintf(
			"argument %d for built-in method %q is not a valid relative reference path", index+1, ref.Target,
		))
	}
}

func (a *Checker) checkBuiltinDisplayValues(ref model.ExpressionReference, name string) {
	switch name {
	case "COLOR_FROMNAME":
		a.checkTransparentColor(ref)
	case "HTML_GETPRINTEDSTR":
		a.checkPrintedString(ref)
	case "COLOR_FROMRGB":
		a.checkRGB(ref)
	case "SETANIMETIMER":
		a.checkAnimeTimer(ref)
	}
}

func (a *Checker) checkTransparentColor(ref model.ExpressionReference) {
	if value, known := methodString(ref, 0); known && model.OrdinalIgnoreCaseFold(value) == "TRANSPARENT" {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q does not accept the transparent color", ref.Target))
	}
}

func (a *Checker) checkPrintedString(ref model.ExpressionReference) {
	if len(ref.Arguments) == 1 && model.TrimSyntaxSpace(ref.Arguments[0].Source, model.DefaultSyntaxPolicy()) != "" {
		a.checkNegativeValue(ref)
	}
}

func (a *Checker) checkRGB(ref model.ExpressionReference) {
	ready := true
	for i := range ref.Arguments {
		value, known := methodInteger(ref, i)
		if known && (value < 0 || value > 255) {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is outside 0..255", i+1, ref.Target), model.ArgumentGuardRGB, model.GuardOperands{Count: i}, 0, ready)
			return
		}
		if !known {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is outside 0..255", i+1, ref.Target), model.ArgumentGuardRGBValue, model.GuardOperands{Index: i}, 0, false)
		}
		ready = ready && known
	}
}

func (a *Checker) checkAnimeTimer(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 0); known && (value < -2147483648 || value > 32767) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q is outside -2147483648..32767", ref.Target))
	}
}

func invalidMethodPath(value string) bool {
	path := strings.ReplaceAll(value, "/", `\`)
	if strings.HasPrefix(path, `\`) || len(path) >= 2 && path[1] == ':' {
		return true
	}
	for part := range strings.SplitSeq(path, `\`) {
		if part == ".." {
			return true
		}
	}
	return false
}

func invalidMethodVariableName(value string) bool {
	if value == "" {
		return true
	}
	return strings.IndexFunc(value, func(r rune) bool {
		return r == '\r' || r == '\n' || strings.ContainsRune("+-*/%=!<>|&^~ \u3000\t\"(){}[],.:\\@$#?;'", r)
	}) >= 0
}
