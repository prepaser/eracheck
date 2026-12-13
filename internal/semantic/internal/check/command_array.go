package check

import (
	"fmt"
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkArrayCommand(source model.SourceFile, statementID model.StatementID, record model.StatementRecord, statement model.Statement, at model.Location) {
	c := newCommandCheck(a, source, record, statement, at)
	c.statementID = statementID
	switch c.cmd {
	case "ARRAYCOPY":
		c.checkArrayCopy()
	case "ARRAYSORT":
		c.checkArraySort()
		c.addDynamicArrayBounds()
	case "ARRAYREMOVE":
		c.checkArrayRemove()
		c.addDynamicArrayBounds()
	case "ARRAYSHIFT":
		c.checkArrayShift()
		c.addDynamicArrayBounds()
	case "VARSET":
		c.checkVarSet()
		c.addDynamicArrayBounds()
	case "CVARSET":
		c.checkCVarSet()
	case "SETBIT", "CLEARBIT", "INVERTBIT":
		c.checkBitCommand()
	case "SWAP":
		c.checkSwap()
	}
	c.commit()
}

func (c *commandCheck) checkArrayCopy() {
	args := c.trimmed
	if len(args) < 2 || omittedArguments(args[:min(len(args), 2)]) {
		c.addArrayCopyConstructionError("ARRAYCOPY requires source and destination variable-name strings")
		return
	}
	if len(args) > 2 {
		c.add("ERA192", "ARRAYCOPY ignores arguments after its second argument")
		args = args[:2]
	}
	for i, arg := range args {
		if stringValue, known := c.typeOf(arg); known && !stringValue {
			c.addArrayCopyConstructionError(fmt.Sprintf("ARRAYCOPY argument %d must be a string expression", i+1))
			return
		}
	}
	if c.argumentsMayFailConstruction(c.raw) {
		return
	}
	sourceName, sourceLiteral := c.constructionString(args[0])
	destinationName, destinationLiteral := c.constructionString(args[1])
	if sourceLiteral && c.isCharacterSystemVariable(sourceName) {
		c.addArrayCopyConstructionError("ARRAYCOPY source cannot be a character variable")
		return
	}
	sourceDecl, sourceKnown := c.a.referenceSourceDeclaration(sourceName)
	destination, destinationKnown := c.a.referenceSourceDeclaration(destinationName)
	closed := c.a.sourcesComplete && strings.EqualFold(strings.TrimSpace(c.a.config.World), "closed")
	if closed && sourceLiteral && !sourceKnown && !c.a.unknownConditionalVariable(sourceName) {
		c.addArrayCopyConstructionError(fmt.Sprintf("ARRAYCOPY source names an undeclared variable %q", sourceName))
		return
	}
	if destinationLiteral && c.isCharacterSystemVariable(destinationName) {
		c.addArrayCopyConstructionError("ARRAYCOPY destination cannot be a character variable")
		return
	}
	if closed && destinationLiteral && !destinationKnown && !c.a.unknownConditionalVariable(destinationName) {
		c.addArrayCopyConstructionError(fmt.Sprintf("ARRAYCOPY destination names an undeclared variable %q", destinationName))
		return
	}
	if destinationLiteral && destinationKnown && destination.Constant {
		c.addArrayCopyConstructionError("ARRAYCOPY destination cannot be CONST")
		return
	}
	if !sourceLiteral || !destinationLiteral {
		c.addDynamicArrayCopyCheck()
		return
	}
	if !sourceKnown || !destinationKnown {
		return
	}
	switch {
	case semanticRank(sourceDecl.Dimensions) != semanticRank(destination.Dimensions):
		c.addArrayCopyConstructionError("ARRAYCOPY source and destination ranks differ")
	case sourceDecl.String != destination.String:
		c.addArrayCopyConstructionError("ARRAYCOPY source and destination types differ")
	}
}

func (c *commandCheck) isCharacterSystemVariable(name string) bool {
	if c.a.unknownConditionalVariable(name) {
		return false
	}
	if declaration, known := c.a.namedDeclaration(name); known {
		return declaration.Character
	}
	spec, known := contracts.SystemVariable(c.a.names.Variable(name))
	return known && spec.Storage == contracts.VariableCharacter
}

func (c *commandCheck) checkArraySort() {
	args := c.raw
	target, targetKnown, ok := c.arraySortTarget(args)
	if !ok || !c.arraySortOrder(args) {
		return
	}
	c.checkArraySortRange(args, target, targetKnown)
}

func (c *commandCheck) arraySortTarget(args []string) (model.ValueDeclaration, bool, bool) {
	if len(args) == 0 || model.TrimSyntaxSpace(args[0], model.DefaultSyntaxPolicy()) == "" || !c.variable(args[0]) {
		c.add("ERA156", "ARRAYSORT requires a mutable one-dimensional variable target")
		return model.ValueDeclaration{}, false, false
	}
	target, targetKnown := c.declaration(args[0])
	if targetKnown && (target.Constant || semanticRank(target.Dimensions) != 1) {
		c.add("ERA156", "ARRAYSORT requires a mutable one-dimensional variable target")
		return target, targetKnown, false
	}
	return target, targetKnown, true
}

func (c *commandCheck) arraySortOrder(args []string) bool {
	if len(args) < 2 {
		return false
	}
	valid := c.a.sortDivisionOrder(args[1])
	orderArg := c.argument(args[1])
	if orderArg.Parsed && orderArg.Actual.Kind == model.ActualName && !valid {
		c.add("ERA156", "ARRAYSORT order must be FORWARD or BACK")
		return false
	}
	return valid
}

func (c *commandCheck) checkArraySortRange(args []string, target model.ValueDeclaration, targetKnown bool) {
	rangeExecutes := c.arraySortRangeExecutes(args)
	targetUsable := targetKnown && !target.Constant && !target.UnknownArray && len(target.Dimensions) == 1
	for i := 2; i < min(len(args), 4); i++ {
		c.checkArraySortArgument(args, i, target, targetUsable, rangeExecutes)
	}
	if len(args) > 4 {
		c.add("ERA190", "ARRAYSORT ignores arguments after its fourth argument")
	}
}

func (c *commandCheck) arraySortRangeExecutes(args []string) bool {
	rangeExecutes := len(args) < 4
	if len(args) >= 4 {
		count, known := c.constant(args[3])
		rangeExecutes = known && int32(count) > 0
	}
	return rangeExecutes
}

func (c *commandCheck) checkArraySortArgument(args []string, i int, target model.ValueDeclaration, targetUsable, rangeExecutes bool) {
	if args[i] == "" {
		c.add("ERA156", fmt.Sprintf("ARRAYSORT argument %d cannot be omitted", i+1))
		return
	}
	if stringValue, known := c.typeOf(args[i]); known && stringValue {
		c.add("ERA156", fmt.Sprintf("ARRAYSORT argument %d must be numeric", i+1))
		return
	}
	value, known := c.constant(args[i])
	if !known {
		return
	}
	value = int(int32(value))
	if value < 0 {
		if i == 3 {
			start, known := c.constant(args[2])
			if known && int32(start) < 0 {
				return
			}
		}
		c.addArrayBound(fmt.Sprintf("ARRAYSORT argument %d cannot be negative", i+1), 1<<2|1<<uint(i), i)
		return
	}
	// Both native runtimes return before touching the array when an explicit
	// count is zero. The start expression is still evaluated, so negative
	// values remain errors, but an out-of-range nonnegative start is ignored.
	if targetUsable && rangeExecutes && i == 2 && value >= target.Dimensions[0] {
		c.addArrayAccessBound("ARRAYSORT start index is outside its target", 1<<2|1<<3, 3)
	}
	if targetUsable && rangeExecutes && i == 3 {
		start, startKnown := c.constant(args[2])
		start = int(int32(start))
		if startKnown && start >= 0 && start < target.Dimensions[0] && value > target.Dimensions[0]-start {
			c.addArrayAccessBound("ARRAYSORT range exceeds its target", 1<<2|1<<3, 3)
		}
	}
}

func (c *commandCheck) checkArrayRemove() {
	args := c.trimmed
	if len(args) < 3 || omittedArguments(args[:min(len(args), 3)]) {
		c.add("ERA156", "ARRAYREMOVE requires a variable target, start, and count")
		return
	}
	if len(args) > 3 {
		c.add("ERA192", "ARRAYREMOVE ignores arguments after its third argument")
		args = args[:3]
	}
	c.checkArrayRemoveTarget(args)
	target, targetKnown := c.declaration(args[0])
	c.checkArrayRemoveArguments(args, target, targetKnown)
}

func (c *commandCheck) checkArrayRemoveTarget(args []string) {
	target, targetKnown := c.declaration(args[0])
	if !c.variable(args[0]) {
		c.add("ERA156", "ARRAYREMOVE requires a mutable variable target")
	} else if targetKnown && (target.Constant || semanticRank(target.Dimensions) != 1) {
		c.add("ERA156", "ARRAYREMOVE requires a mutable one-dimensional target")
	}
}

func (c *commandCheck) checkArrayRemoveArguments(args []string, target model.ValueDeclaration, targetKnown bool) {
	targetUsable := targetKnown && !target.Constant && !target.UnknownArray && len(target.Dimensions) == 1
	rangeExecutes := c.arrayRemoveRangeExecutes(args)
	for i, arg := range args[1:] {
		c.checkArrayRemoveArgument(arg, i, target, targetUsable, rangeExecutes)
	}
}

func (c *commandCheck) checkArrayRemoveArgument(arg string, i int, target model.ValueDeclaration, targetUsable, rangeExecutes bool) {
	if stringValue, known := c.typeOf(arg); known && stringValue {
		c.add("ERA156", fmt.Sprintf("ARRAYREMOVE argument %d must be numeric", i+2))
		return
	}
	value, known := c.constant(arg)
	if !known {
		return
	}
	value = int(int32(value))
	if i != 0 {
		if c.a.config.Engine == "emuera-1824" && value < 0 {
			start, known := c.constant(c.trimmed[1])
			if !known || int32(start) >= 0 {
				c.addArrayBound("ARRAYREMOVE count cannot be negative", 1<<1|1<<2, 2)
			}
		}
		return
	}
	if value < 0 {
		c.addArrayBound("ARRAYREMOVE start index cannot be negative", 1<<1|1<<2, 1)
	} else if targetUsable && rangeExecutes && (value > target.Dimensions[0] || !target.String && value == target.Dimensions[0]) {
		c.addArrayAccessBound("ARRAYREMOVE start index is outside its target", 1<<1|1<<2, 1)
	} else if targetUsable && rangeExecutes && value > 0 {
		count, known := c.constant(c.trimmed[2])
		if known && int32(count) > 0 && int64(value)+int64(int32(count)) > math.MaxInt32 {
			c.addArrayAccessBound("ARRAYREMOVE range arithmetic overflows Int32", 1<<1|1<<2, 1)
		}
	}
}

func (c *commandCheck) arrayRemoveRangeExecutes(args []string) bool {
	if len(args) < 3 {
		return false
	}
	count, known := c.constant(args[2])
	if !known {
		return false
	}
	count = int(int32(count))
	if count < 0 && strings.EqualFold(strings.TrimSpace(c.a.config.Engine), "emuera-1824") {
		return false
	}
	if count != 0 {
		return true
	}
	// emuera-1824 checks the count and returns before resolving the target
	// when it is zero. emuera-em calls RemoveArray even for zero, where the
	// target range check still runs. The common profile cannot prove either
	// behavior, so it must stay silent on this boundary.
	switch strings.ToLower(strings.TrimSpace(c.a.config.Engine)) {
	case "emuera-1824":
		return false
	case "emuera-em":
		return true
	default:
		return false
	}
}

func (c *commandCheck) checkArrayShift() {
	args := c.trimmed
	if len(args) < 3 {
		c.add("ERA156", "ARRAYSHIFT requires a one-dimensional target, shift, fill value, and at most start and count")
		return
	}
	if len(args) > 5 {
		c.add("ERA192", "ARRAYSHIFT ignores arguments after its fifth argument")
		args = args[:5]
	}
	if omittedArguments(args) {
		c.add("ERA156", "ARRAYSHIFT arguments cannot be omitted")
		return
	}
	target, targetKnown := c.checkArrayShiftTarget(args)
	c.checkArrayShiftBounds(args, target, targetKnown)
}

func (c *commandCheck) checkArrayShiftTarget(args []string) (model.ValueDeclaration, bool) {
	target, targetKnown := c.declaration(args[0])
	if !c.variable(args[0]) {
		c.add("ERA156", "ARRAYSHIFT requires a mutable one-dimensional target")
	} else if targetKnown && (target.Constant || semanticRank(target.Dimensions) != 1) {
		c.add("ERA156", "ARRAYSHIFT requires a mutable one-dimensional target")
	}
	if targetKnown {
		if stringValue, known := c.typeOf(args[2]); known && stringValue != target.String {
			c.add("ERA156", "ARRAYSHIFT fill value type does not match its target")
		}
	}
	return target, targetKnown
}

func (c *commandCheck) checkArrayShiftBounds(args []string, target model.ValueDeclaration, targetKnown bool) {
	shift, shiftKnown := c.constant(args[1])
	executes := shiftKnown && int32(shift) != 0
	rangeExecutes := len(args) < 5
	if len(args) >= 5 {
		count, known := c.constant(args[4])
		rangeExecutes = known && int32(count) > 0
	}
	targetUsable := targetKnown && !target.Constant && !target.UnknownArray && len(target.Dimensions) == 1
	if shiftKnown && executes && rangeExecutes && int32(shift) == math.MinInt32 {
		start, startKnown := 0, true
		if len(args) > 3 {
			start, startKnown = c.constant(args[3])
		}
		if startKnown && int32(start) >= 0 && (!targetUsable || int32(start) < int32(target.Dimensions[0])) {
			c.addArrayAccessBound("ARRAYSHIFT shift cannot be Int32.MinValue", 1<<1|1<<2|1<<3|1<<4, 5)
		}
	}
	for _, i := range []int{1, 3, 4} {
		c.checkArrayShiftArgument(args, i, target, targetUsable, executes, rangeExecutes)
	}
}

func (c *commandCheck) checkArrayShiftArgument(args []string, i int, target model.ValueDeclaration, targetUsable, executes, rangeExecutes bool) {
	if i >= len(args) {
		return
	}
	if stringValue, known := c.typeOf(args[i]); known && stringValue {
		c.add("ERA156", fmt.Sprintf("ARRAYSHIFT argument %d must be numeric", i+1))
		return
	}
	value, known := c.constant(args[i])
	if !known || i < 3 || !executes {
		return
	}
	value = int(int32(value))
	if value < 0 {
		if i == 4 {
			start, known := c.constant(args[3])
			if known && int32(start) < 0 {
				return
			}
		}
		c.addArrayBound(fmt.Sprintf("ARRAYSHIFT argument %d cannot be negative", i+1), 1<<1|1<<3|1<<uint(i), i)
	} else if i == 3 && targetUsable && rangeExecutes && value >= target.Dimensions[0] {
		c.addArrayAccessBound("ARRAYSHIFT start index is outside its target", 1<<1|1<<2|1<<3|1<<4, 5)
	}
}

func (c *commandCheck) checkVarSet() {
	args := c.trimmed
	if len(args) < 1 {
		c.add("ERA156", "VARSET requires a target and at most value, start, and end")
		return
	}
	if len(args) > 4 {
		c.add("ERA192", "VARSET ignores arguments after its fourth argument")
		args = args[:4]
	}
	if omittedArguments(args) {
		c.add("ERA156", "VARSET supplied arguments cannot be omitted")
		return
	}
	if !c.variable(args[0]) {
		c.add("ERA156", "VARSET requires an assignable variable target")
		return
	}
	decl, known := c.declaration(args[0])
	if !known {
		return
	}
	c.checkVarSetValue(args, decl)
	c.checkVarSetRange(args, decl)
}

func (c *commandCheck) checkVarSetValue(args []string, decl model.ValueDeclaration) {
	if decl.Constant {
		c.add("ERA156", "VARSET cannot modify a CONST target")
		return
	}
	if len(args) > 1 {
		if actualString, known := c.typeOf(args[1]); known && actualString != decl.String {
			c.add("ERA156", "VARSET value type does not match its target")
		}
	}
}

func (c *commandCheck) checkVarSetRange(args []string, decl model.ValueDeclaration) {
	reported := false
	for i := 2; i < len(args); i++ {
		if stringValue, known := c.typeOf(args[i]); known && stringValue {
			c.add("ERA156", fmt.Sprintf("VARSET argument %d must be numeric", i+1))
			continue
		}
		if len(decl.Dimensions) != 1 || decl.UnknownArray {
			continue
		}
		limit := decl.Dimensions[0]
		if bound, known := c.constant(args[i]); !reported && known && (int32(bound) < 0 || int64(int32(bound)) > int64(limit)) {
			reported = true
			c.addVarSetBound("ERA138", fmt.Sprintf("VARSET range argument %d is outside local array boundary 0..%d", i+1, limit), args, i)
		}
	}
}

func (c *commandCheck) checkCVarSet() {
	args := c.trimmed
	if len(args) < 1 {
		c.add("ERA156", "CVARSET requires a character-variable target")
		return
	}
	if len(args) > 5 {
		c.add("ERA192", "CVARSET ignores arguments after its fifth argument")
		args = args[:5]
	}
	if omittedArguments(args) {
		c.add("ERA156", "CVARSET supplied arguments cannot be omitted")
		return
	}
	if !c.variable(args[0]) {
		c.add("ERA156", "CVARSET requires a mutable character-variable target")
		return
	}
	declaration, known := c.declaration(args[0])
	if !known {
		name := c.argument(args[0]).Actual.Name
		if spec, ok := contracts.SystemVariable(c.a.names.Variable(name)); ok && !c.a.unknownConditionalVariable(name) {
			if spec.Storage != contracts.VariableCharacter || spec.Rank == 2 || spec.Constant {
				c.add("ERA156", "CVARSET requires a mutable character variable of rank zero or one")
				return
			}
		}
	} else if !declaration.Character || len(declaration.Dimensions) == 2 || declaration.Constant {
		c.add("ERA156", "CVARSET requires a mutable character variable of rank zero or one")
		return
	}
	if !known {
		declaration, known = c.dynamicArrayDeclaration()
	}
	if known && len(args) > 2 {
		if stringValue, typeKnown := c.typeOf(args[2]); typeKnown && stringValue != declaration.String {
			if key, literal := semanticStringLiteral(args[1]); !literal {
				c.add("ERA156", "CVARSET value type does not match its target")
			} else if _, present := contracts.ResolveStringIndexValueWithDeclaration(c.a.loader.CSVNameTables, c.a.loader.ERDNameTables,
				c.argument(args[0]).Actual.Name, 1, key, declaration, known, c.a.loader.Aliases); present {
				c.add("ERA156", "CVARSET value type does not match its target")
			}
		}
	}
	for i := 3; i < len(args); i++ {
		if stringValue, known := c.typeOf(args[i]); known && stringValue {
			c.add("ERA156", fmt.Sprintf("CVARSET argument %d must be numeric", i+1))
		} else if value, known := c.constant(args[i]); known {
			bound := int32(value)
			if bound < 0 {
				c.addVarSetBound("ERA156", fmt.Sprintf("CVARSET argument %d cannot be negative", i+1), args, i)
			} else if i == 3 && bound == math.MaxInt32 {
				c.addVarSetBound("ERA156", "CVARSET start cannot identify a character slot", args, i)
			}
		}
	}
}

func (c *commandCheck) checkBitCommand() {
	args := c.raw
	if len(args) < 2 {
		c.add("ERA156", c.cmd+" requires a variable target and at least one bit")
		return
	}
	for i, arg := range args {
		if model.TrimSyntaxSpace(arg, model.DefaultSyntaxPolicy()) == "" {
			if i == 0 {
				c.add("ERA156", c.cmd+" requires a variable target and at least one bit")
			} else {
				c.add("ERA156", fmt.Sprintf("%s bit argument %d cannot be omitted", c.cmd, i+1))
			}
			return
		}
		if stringValue, known := c.typeOf(arg); known && stringValue {
			if i == 0 {
				c.add("ERA156", c.cmd+" requires a mutable numeric variable target")
			} else {
				c.add("ERA156", fmt.Sprintf("%s bit argument %d must be numeric", c.cmd, i+1))
			}
			return
		}
	}
	if c.argumentsMayFailConstruction(args) {
		return
	}
	assignable, certain := c.a.assignableTarget(args[0])
	if certain && !assignable {
		c.add("ERA156", c.cmd+" requires a variable target and at least one bit")
		return
	}
	if decl, known := c.declaration(args[0]); certain && known && (decl.Constant || decl.String) {
		c.add("ERA156", c.cmd+" requires a mutable numeric variable target")
		return
	}
	for i, arg := range args[1:] {
		if bit, known := c.constant(arg); known && (bit < 0 || bit > 63) {
			c.add("ERA156", fmt.Sprintf("%s bit argument %d is outside 0..63", c.cmd, i+2))
			return
		} else if !known {
			c.a.result.RuntimeChecks = append(c.a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: c.statementID, Candidate: model.DiagnosticCandidate{At: c.at, Code: "ERA156", Message: fmt.Sprintf("%s bit argument %d is outside 0..63", c.cmd, i+2)},
				ArgumentGuard: model.ArgumentGuardBitCommand, GuardBuiltin: c.cmd,
				GuardOperands: model.GuardOperands{Index: i + 1}, Suppressed: true,
			})
		}
	}
}

func (c *commandCheck) checkSwap() {
	args := c.trimmed
	if len(args) < 2 {
		c.add("ERA156", "SWAP requires two assignable variable targets")
		return
	}
	if len(args) > 2 {
		c.add("ERA192", "SWAP ignores arguments after its second argument")
		args = args[:2]
	}
	leftAssignable, leftCertain := c.a.assignableTarget(args[0])
	rightAssignable, rightCertain := c.a.assignableTarget(args[1])
	if omittedArguments(args) || leftCertain && !leftAssignable || rightCertain && !rightAssignable {
		c.add("ERA156", "SWAP requires two assignable variable targets")
		return
	}
	if !leftCertain || !rightCertain {
		return
	}
	left, leftKnown := c.declaration(args[0])
	right, rightKnown := c.declaration(args[1])
	if leftKnown && left.Constant || rightKnown && right.Constant {
		c.add("ERA156", "SWAP cannot modify a CONST target")
	} else if leftKnown && rightKnown && left.String != right.String {
		c.add("ERA156", "SWAP targets must have the same value type")
	}
}

func (a *Checker) assignableTarget(source string) (bool, bool) {
	argument := a.argument(source)
	if semanticVariable(argument) {
		return true, true
	}
	if argument.Parsed {
		return false, true
	}
	colon := strings.IndexByte(source, ':')
	if colon <= 0 || !strings.Contains(source[colon+1:], `@"`) && !strings.Contains(source[colon+1:], `\@`) {
		return false, false
	}
	_, known := a.namedDeclaration(model.TrimSyntaxSpace(source[:colon], model.DefaultSyntaxPolicy()))
	return known, known
}

func (a *Checker) namedDeclaration(name string) (model.ValueDeclaration, bool) {
	if a.unknownConditionalVariable(name) {
		return model.ValueDeclaration{}, false
	}
	return a.namedVariable(a.function, name)
}
