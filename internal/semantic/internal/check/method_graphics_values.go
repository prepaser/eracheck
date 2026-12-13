package check

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

const graphicsImageSize = 8192

func (a *Checker) graphicsMethodIssue(ref model.ExpressionReference, code, message string) {
	candidate := model.DiagnosticCandidate{At: ref.At, Code: code, Message: message}
	if a.validationPhase != contracts.ValidationParse {
		if !ref.Excluded || a.validationPhase == contracts.ValidationBuild {
			name := Key(ref.Target)
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: ref.Statement, Site: ref.Site, Candidate: candidate, PreconditionBuiltin: name, Suppressed: name != "GGETTEXTSIZE",
				OnConstruction: a.validationPhase == contracts.ValidationBuild,
			})
		}
		return
	}
	a.result.Candidates = append(a.result.Candidates, candidate)
}

// checkGraphicsValues validates literal arguments whose conversion is part of
// the graphics method contract. Image existence and image bounds belong to the
// flow stage; semantic analysis has no graphics state.
func (a *Checker) checkGraphicsValues(ref model.ExpressionReference, name string) {
	if a.legacyWinAPIGraphicsGuard(name) {
		return
	}
	switch name {
	case "GCREATE":
		if !a.graphicsArgumentsReachable(ref, name) {
			return
		}
		a.checkGraphicsCreateValues(ref, 1)
	case "SPRITEANIMECREATE":
		value, known := methodString(ref, 0)
		if known && value == "" {
			return
		}
		if !a.graphicsArgumentsReachable(ref, name) {
			return
		}
		a.checkGraphicsCreateValues(ref, 1)
	case "GDASHSTYLE":
		a.checkGraphicsDashStyleValues(ref)
	case "GGETTEXTSIZE":
		a.checkGraphicsFontSize(ref)
	}

	if !a.graphicsArgumentsReachable(ref, name) {
		return
	}

	switch name {
	case "GFILLRECTANGLE":
		a.checkGraphicsRectangle(ref, 1, false)
	case "GDRAWG":
		if !a.checkGraphicsRectangle(ref, 2, false) || !a.checkGraphicsRectangle(ref, 6, false) {
			return
		}
		a.checkGraphicsColorMatrix(ref, 10)
	case "GDRAWSPRITE":
		switch len(ref.Arguments) {
		case 4:
			a.checkGraphicsPoint(ref, 2)
		case 6, 7:
			if !a.checkGraphicsRectangle(ref, 2, false) {
				return
			}
			if len(ref.Arguments) == 7 {
				a.checkGraphicsColorMatrix(ref, 6)
			}
		}
	case "SPRITECREATE":
		if len(ref.Arguments) == 6 {
			if !a.checkGraphicsRectangle(ref, 2, false) {
				return
			}
			x, xKnown := methodInteger(ref, 2)
			y, yKnown := methodInteger(ref, 3)
			width, widthKnown := methodInteger(ref, 4)
			height, heightKnown := methodInteger(ref, 5)
			if xKnown && yKnown && widthKnown && heightKnown && spriteRectangleOutsideImageLimits(x, y, width, height, a.config.Engine) {
				a.graphicsMethodIssue(ref, "ERA178", "sprite rectangle lies outside the maximum image boundary")
			}
		}
	case "SPRITEANIMEADDFRAME":
		if !a.checkGraphicsRectangle(ref, 2, false) {
			return
		}
		a.checkGraphicsPoint(ref, 6)
	case "GGETCOLOR":
		a.checkGraphicsPoint(ref, 1)
	case "GSETCOLOR":
		if !a.graphicsColorIsValid(ref, 1) {
			return
		}
		a.checkGraphicsPoint(ref, 2)
	case "GDRAWGWITHMASK":
		a.checkGraphicsPoint(ref, 3)
	case "GDRAWGWITHROTATE":
		if len(ref.Arguments) == 5 {
			a.checkGraphicsPoint(ref, 3)
		}
	case "GDRAWLINE":
		if !a.checkGraphicsPoint(ref, 1) {
			return
		}
		a.checkGraphicsPoint(ref, 3)
	case "GDRAWTEXT":
		if len(ref.Arguments) == 4 {
			a.checkGraphicsPoint(ref, 2)
		}
	case "CBGSETG", "CBGSETSPRITE":
		a.checkGraphicsPoint(ref, 1)
	case "SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR":
		a.checkGraphicsPoint(ref, 1)
	}
}

func (a *Checker) checkGraphicsCreateValues(ref model.ExpressionReference, first int) {
	for _, index := range []int{first, first + 1} {
		value, known := methodInteger(ref, index)
		if !known {
			continue
		}
		if value < 1 || value > graphicsImageSize {
			a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q must be in range 1..%d", index+1, ref.Target, graphicsImageSize,
			))
			return
		}
	}
}

func (a *Checker) checkGraphicsDashStyleValues(ref model.ExpressionReference) {
	if !validGraphicsID(ref) {
		return
	}
	for _, enum := range []struct {
		index     int
		valid     func(int) bool
		name      string
		rangeText string
	}{{1, func(value int) bool { return value >= 0 && value <= 5 }, "DashStyle", "0..5"},
		{2, func(value int) bool { return value == 0 || value == 2 || value == 3 }, "DashCap", "{0,2,3}"}} {
		index := enum.index
		value, known := methodInteger(ref, index)
		if known && !enum.valid(value) {
			a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q is outside %s enum values %s", index+1, ref.Target, enum.name, enum.rangeText,
			))
			return
		}
	}
}

func (a *Checker) checkGraphicsFontSize(ref model.ExpressionReference) {
	value, known := methodInteger(ref, 2)
	if known && value <= 0 {
		a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q must be positive", ref.Target))
	}
}

// graphicsArgumentsReachable filters arguments that the runtime cannot read
// after a definitely invalid eager prefix. It cannot prove resource existence.
func (a *Checker) graphicsArgumentsReachable(ref model.ExpressionReference, name string) bool {
	if len(ref.Arguments) == 0 {
		return false
	}
	if id, known := methodInteger(ref, 0); known && (id < 0 || int64(id) > math.MaxInt32) {
		return false
	}
	switch name {
	case "GDRAWG", "GDRAWGWITHMASK", "GDRAWGWITHROTATE":
		if id, known := methodInteger(ref, 1); known && (id < 0 || int64(id) > math.MaxInt32) {
			return false
		}
	case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME", "GDRAWSPRITE", "CBGSETSPRITE":
		if value, known := methodString(ref, 0); known && value == "" {
			return false
		}
		if name == "SPRITECREATE" || name == "SPRITEANIMEADDFRAME" {
			if id, known := methodInteger(ref, 1); known && (id < 0 || int64(id) > math.MaxInt32) {
				return false
			}
		}
	}
	return true
}

func (a *Checker) graphicsColorIsValid(ref model.ExpressionReference, index int) bool {
	value, known := methodInteger(ref, index)
	return !known || value >= 0 && int64(value) <= math.MaxUint32
}

func (a *Checker) checkGraphicsPoint(ref model.ExpressionReference, first int) bool {
	for _, index := range []int{first, first + 1} {
		value, known := methodInteger(ref, index)
		if known && (value < math.MinInt32 || value > math.MaxInt32) {
			a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q is outside the signed 32-bit range", index+1, ref.Target,
			))
			return false
		}
	}
	return true
}

func (a *Checker) checkGraphicsRectangle(ref model.ExpressionReference, first int, positive bool) bool {
	if !a.checkGraphicsPoint(ref, first) {
		return false
	}
	for _, index := range []int{first + 2, first + 3} {
		value, known := methodInteger(ref, index)
		if !known {
			continue
		}
		if value < math.MinInt32 || value > math.MaxInt32 {
			a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q is outside the signed 32-bit range", index+1, ref.Target,
			))
			return false
		}
		if value == 0 || positive && value < 0 {
			a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q must be a nonzero signed 32-bit value", index+1, ref.Target,
			))
			return false
		}
	}
	return true
}

func (a *Checker) checkGraphicsColorMatrix(ref model.ExpressionReference, index int) {
	if index < 0 || index >= len(ref.Arguments) {
		return
	}
	argument := ref.Arguments[index]
	if !argument.Declared || argument.Declaration.Character || argument.Declaration.String || argument.Declaration.UnknownArray {
		return
	}
	rank := len(argument.Declaration.Dimensions)
	if rank != 2 && rank != 3 || argument.Actual.Kind != model.ActualWholeArray && argument.Actual.Kind != model.ActualElement {
		return
	}
	offsets, known := graphicsMatrixOffsets(argument, rank)
	if !known {
		return
	}
	dimensions := argument.Declaration.Dimensions
	valid := false
	if rank == 2 {
		valid = matrixAxisContains(dimensions[0], offsets[0], 5) && matrixAxisContains(dimensions[1], offsets[1], 5)
	} else {
		valid = matrixAxisContains(dimensions[0], offsets[0], 1) &&
			matrixAxisContains(dimensions[1], offsets[1], 5) && matrixAxisContains(dimensions[2], offsets[2], 5)
	}
	if !valid {
		a.graphicsMethodIssue(ref, "ERA178", fmt.Sprintf(
			"argument %d for built-in method %q does not provide a 5x5 color matrix", index+1, ref.Target,
		))
	}
}

func matrixAxisContains(dimension, offset, width int) bool {
	return dimension >= width && offset >= 0 && offset <= dimension-width
}

func graphicsMatrixOffsets(argument model.Argument, rank int) ([]int, bool) {
	if argument.Actual.Kind == model.ActualWholeArray {
		return make([]int, rank), true
	}
	if !argument.Actual.Exact {
		return nil, false
	}
	parts := strings.Split(strings.TrimPrefix(argument.Actual.Suffix, ":"), ":")
	if len(parts) != rank {
		return nil, false
	}
	offsets := make([]int, rank)
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return nil, false
		}
		offsets[i] = value
	}
	return offsets, true
}
