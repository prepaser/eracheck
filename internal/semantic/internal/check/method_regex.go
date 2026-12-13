package check

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (a *Checker) checkBuiltinRegex(ref model.ExpressionReference, name string) {
	if name == "REPLACE" && a.config.Engine == "emuera-em" && len(ref.Arguments) == 4 {
		mode, known := methodInteger(ref, 3)
		pattern, literal := methodString(ref, 1)
		if known && nativeReplaceMode(mode) == 2 && literal && pattern == "" {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q cannot be empty in literal mode", ref.Target), model.ArgumentGuardOperands, model.GuardOperands{Count: 4}, 0, methodLiteralOperands(ref, 4))
		}
	}
	index := regexArgument(ref, name)
	if pattern, known := methodString(ref, index); index >= 0 && known && malformedMethodRegex(pattern) {
		message := fmt.Sprintf("argument %d for built-in method %q is an invalid regular expression literal", index+1, ref.Target)
		if name != "FINDELEMENT" && name != "FINDLASTELEMENT" {
			if name == "REPLACE" || name == "REGEXPMATCH" {
				mask := 1
				ready := methodLiteralOperands(ref, 1)
				if name == "REPLACE" && len(ref.Arguments) == 4 {
					mask |= 1 << 3
					_, modeKnown := methodInteger(ref, 3)
					ready = ready && modeKnown
				}
				a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardMask, model.GuardOperands{Mask: uint64(mask)}, 0, ready)
			} else {
				a.methodIssue(ref, "ERA178", message)
			}
			return
		}
		first, _ := a.builtinArrayArgument(ref.Owner, ref.Arguments[0])
		if first.Declared && !first.Declaration.Ref && !first.Declaration.Character &&
			first.Actual.Kind == model.ActualName && len(first.Declaration.Dimensions) == 1 {
			start, startKnown := methodRangeValue(ref, 2, 0, true)
			endOmitted := len(ref.Arguments) <= 3 || model.TrimSyntaxSpace(ref.Arguments[3].Source, model.DefaultSyntaxPolicy()) == ""
			exactOmitted := len(ref.Arguments) <= 4 || model.TrimSyntaxSpace(ref.Arguments[4].Source, model.DefaultSyntaxPolicy()) == ""
			if startKnown && start == 0 && endOmitted && exactOmitted {
				a.methodIssue(ref, "ERA178", message)
				return
			}
		}
		if !usableArrayRange(ref, first.Declaration) {
			a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardArrayRange, model.GuardOperands{}, -1, false)
			return
		}
		limit := limit(first.Declaration.Dimensions)
		start, startKnown := methodRangeValue(ref, 2, 0, true)
		end, endKnown := methodRangeValue(ref, 3, limit, true)
		ready := startKnown && endKnown && start >= 0 && start <= limit && end >= 0 && end <= limit && arraySearchLiteralSelectorReady(ref, limit)
		if len(ref.Arguments) > 4 && ref.Arguments[4].Source != "" {
			_, known := methodInteger(ref, 4)
			ready = ready && known
		}
		a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardArrayRange, model.GuardOperands{}, limit, ready)
	}
}

func regexArgument(ref model.ExpressionReference, name string) int {
	switch name {
	case "REGEXPMATCH", "STRCOUNT":
		return 1
	case "REPLACE":
		return replaceRegexArgument(ref)
	case "FINDELEMENT", "FINDLASTELEMENT":
		if len(ref.Arguments) > 0 && ref.Arguments[0].ValueKnown && ref.Arguments[0].ValueString {
			return 1
		}
	}
	return -1
}

func replaceRegexArgument(ref model.ExpressionReference) int {
	if len(ref.Arguments) < 4 || model.TrimSyntaxSpace(ref.Arguments[3].Source, model.DefaultSyntaxPolicy()) == "" {
		return 1
	}
	if mode, known := methodInteger(ref, 3); known && nativeReplaceMode(mode) != 2 {
		return 1
	}
	return -1
}

func nativeReplaceMode(value int) int { return int(int32(value)) }

func malformedMethodRegex(pattern string) bool {
	return literal.RegexInvalid(pattern)
}
