package check

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkDisplayCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	c := newCommandCheck(a, source, record, statement, at)
	switch c.cmd {
	case "BAR", "BARL":
		c.checkBar()
	case "POWER":
		c.checkPower()
	case "TIMES":
		c.checkTimes()
	case "PRINT_IMG":
		c.checkPrintImage()
	case "PRINT_RECT", "PRINT_SPACE":
		c.checkPrintShape()
	case "PRINTBUTTON", "PRINTBUTTONC", "PRINTBUTTONLC":
		c.checkPrintButton()
	case "SETCOLOR", "SETBGCOLOR":
		c.checkColor()
	case "SPLIT":
		c.checkSplit()
	case "TINPUT", "TONEINPUT", "TINPUTS", "TONEINPUTS":
		c.checkTextInput()
	}
	c.commit()
}

func (a *Checker) checkPrintValueCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	c := newCommandCheck(a, source, record, statement, at)
	if omittedArguments(model.PrintValueOperands(statement.Operands, model.DefaultSyntaxPolicy())) {
		c.add("ERA156", c.cmd+commandArgumentsCannotBeOmitted)
	}
	c.commit()
}

func printValueOutputCommand(name string) bool {
	rest, ok := strings.CutPrefix(name, "PRINT")
	if !ok {
		return false
	}
	rest, _ = strings.CutPrefix(rest, "SINGLE")
	rest, ok = strings.CutPrefix(rest, "V")
	return ok && strings.IndexFunc(rest, func(r rune) bool { return !strings.ContainsRune("KDLWN", r) }) < 0
}

func (c *commandCheck) checkBar() {
	args := c.trimmed
	if len(args) < 3 {
		c.add("ERA156", c.cmd+" requires exactly three numeric expressions")
		return
	}
	if len(args) > 3 {
		c.add("ERA192", c.cmd+" ignores arguments after its third argument")
		args = args[:3]
	}
	if omittedArguments(args) {
		c.add("ERA156", c.cmd+commandArgumentsCannotBeOmitted)
		return
	}
	for i, arg := range args {
		if stringValue, known := c.typeOf(arg); known && stringValue {
			c.add("ERA156", fmt.Sprintf(commandArgumentMustBeNumeric, c.cmd, i+1))
		}
	}
	if value, known := c.constant(args[1]); known && value <= 0 {
		c.add("ERA156", c.cmd+" maximum must be positive")
	}
	if value, known := c.constant(args[2]); known && (value <= 0 || value >= 100) {
		c.add("ERA156", c.cmd+" length must be in 1..99")
	}
}

func (c *commandCheck) checkPower() {
	args := c.trimmed
	if len(args) < 3 {
		c.add("ERA156", "POWER requires a variable target and two numeric expressions")
		return
	}
	if len(args) > 3 {
		c.add("ERA192", "POWER ignores arguments after its third argument")
	}
	if omittedArguments(args[:3]) {
		c.add("ERA156", "POWER"+commandArgumentsCannotBeOmitted)
		return
	}
	valid := true
	for i, arg := range args[1:3] {
		if stringValue, known := c.typeOf(arg); known && stringValue {
			c.add("ERA156", fmt.Sprintf("POWER argument %d must be numeric", i+2))
			valid = false
		}
	}
	decl, known := c.declaration(args[0])
	if valid && !(known && decl.String) && c.argumentsMayFailConstruction(args) {
		return
	}
	if !c.variable(args[0]) || known && (decl.Constant || decl.String) {
		c.add("ERA156", "POWER requires a mutable numeric variable target")
		valid = false
	}
	base, baseKnown := c.constant(args[1])
	exponent, exponentKnown := c.constant(args[2])
	if valid && baseKnown && exponentKnown && semanticPowerOverflows(base, exponent) {
		c.add("ERA156", "POWER has a constant result outside the signed 64-bit range")
	}
}

func (c *commandCheck) checkTimes() {
	args := c.raw
	if len(args) < 2 || omittedArguments(args[:min(len(args), 2)]) {
		c.add("ERA156", "TIMES requires a mutable numeric variable and a real-number literal")
		return
	}
	decl, known := c.declaration(args[0])
	if !c.variable(args[0]) || known && (decl.Constant || decl.String) {
		c.add("ERA156", "TIMES requires a mutable numeric variable target")
	}
	ignored, malformed := timesFactorSyntax(strings.Join(args[1:], ","), c.a.config.Engine == "emuera-em")
	if malformed {
		c.add("ERA186", "TIMES argument 2 is not a real-number literal; Emuera substitutes zero")
	} else if ignored {
		c.add("ERA186", "TIMES ignores source after its numeric factor")
	}
}

func (c *commandCheck) checkPrintImage() {
	args := c.trimmed
	if len(args) == 0 || omittedArguments(args) {
		c.add("ERA156", "PRINT_IMG requires a non-omitted image-name expression")
		return
	}
	if len(args) > 6 {
		c.add("ERA156", "PRINT_IMG accepts at most two alternate names and three dimensions")
		return
	}
	if stringValue, known := c.typeOf(args[0]); known && !stringValue {
		c.add("ERA156", "PRINT_IMG argument 1 must be a string expression")
	}
	c.checkPrintImageArguments(args[1:])
}

func (c *commandCheck) checkPrintImageArguments(args []string) {
	numericSeen, numericCount := false, 0
	for i, arg := range args {
		stringValue, known := c.typeOf(arg)
		if !known {
			stringValue, known = semanticLiteralMixed(arg)
		}
		if !known {
			continue
		}
		if stringValue {
			if numericSeen || i >= 2 {
				c.add("ERA156", fmt.Sprintf("PRINT_IMG argument %d cannot be a string in this position", i+2))
				break
			}
			continue
		}
		numericSeen = true
		numericCount++
		if numericCount > 3 {
			c.add("ERA156", "PRINT_IMG accepts at most three numeric dimensions")
			break
		}
	}
}

func (c *commandCheck) checkPrintShape() {
	args := c.trimmed
	if len(args) != 1 && len(args) != 4 {
		c.add("ERA156", c.cmd+" requires either one or four numeric dimensions")
		return
	}
	if omittedArguments(args) {
		c.add("ERA156", c.cmd+" dimensions cannot be omitted")
		return
	}
	if c.cmd == "PRINT_SPACE" && len(args) == 4 {
		c.add("ERA194", "PRINT_SPACE accepts four dimensions but warns about the three excess values")
	}
	for i, arg := range args {
		if stringValue, known := semanticLiteralMixed(arg); known && stringValue {
			c.add("ERA156", fmt.Sprintf("%s argument %d must be numeric", c.cmd, i+1))
		}
		if c.a.config.Engine == "emuera-1824" && (c.cmd != "PRINT_SPACE" || i == 0) {
			if value, known := c.constant(arg); known && (value < 0 || int64(value) > math.MaxInt32) {
				c.add("ERA156", fmt.Sprintf("%s argument %d is outside 0..2147483647", c.cmd, i+1))
			}
		}
	}
}

func (c *commandCheck) checkPrintButton() {
	args := c.trimmed
	if len(args) < 2 {
		c.add("ERA156", c.cmd+" requires a string label and one value expression")
		return
	}
	if len(args) > 2 {
		c.add("ERA192", c.cmd+" ignores arguments after its second argument")
		args = args[:2]
	}
	if omittedArguments(args) {
		c.add("ERA156", c.cmd+commandArgumentsCannotBeOmitted)
		return
	}
	if stringValue, known := c.typeOf(args[0]); known && !stringValue {
		c.add("ERA156", c.cmd+" label must be a string expression")
	}
}

func (c *commandCheck) checkColor() {
	args := c.trimmed
	if len(args) == 0 || len(args) == 2 {
		c.add("ERA156", c.cmd+" requires one packed color or three color components")
		return
	}
	if len(args) > 3 {
		c.add("ERA192", c.cmd+" ignores arguments after its third argument")
		args = args[:3]
	}
	if omittedArguments(args) {
		c.add("ERA156", c.cmd+commandArgumentsCannotBeOmitted)
		return
	}
	for i, arg := range args {
		if stringValue, known := c.typeOf(arg); known && stringValue {
			c.add("ERA156", fmt.Sprintf("%s argument %d must be numeric", c.cmd, i+1))
		} else if (c.cmd == "SETCOLOR" || c.cmd == "SETBGCOLOR") && len(args) == 3 {
			if value, known := c.constant(arg); known && (value < 0 || value > 255) {
				c.add("ERA156", fmt.Sprintf("%s argument %d is outside 0..255", c.cmd, i+1))
			}
		}
	}
}

func (c *commandCheck) checkSplit() {
	args := c.trimmed
	if len(args) < 3 {
		c.add("ERA156", "SPLIT requires two string expressions, a string-array target, and at most one numeric target")
		return
	}
	if len(args) > 4 {
		c.add("ERA192", "SPLIT ignores arguments after its fourth argument")
		args = args[:4]
	}
	if omittedArguments(args) {
		c.add("ERA156", "SPLIT"+commandArgumentsCannotBeOmitted)
		return
	}
	c.checkSplitStrings(args)
	c.checkSplitTargets(args)
}

func (c *commandCheck) checkSplitStrings(args []string) {
	for i := range 2 {
		if stringValue, known := c.typeOf(args[i]); known && !stringValue {
			c.add("ERA156", fmt.Sprintf("SPLIT argument %d must be a string expression", i+1))
		}
	}
}

func (c *commandCheck) checkSplitTargets(args []string) {
	decl, known := c.declaration(args[2])
	if !c.variable(args[2]) || known && (decl.Constant || !decl.String) {
		c.add("ERA156", "SPLIT argument 3 must be a mutable string-array target")
	}
	if len(args) == 4 {
		decl, known = c.declaration(args[3])
		if !c.variable(args[3]) || known && (decl.Constant || decl.String) {
			c.add("ERA156", "SPLIT argument 4 must be a mutable numeric target")
		}
	}
}

func (c *commandCheck) checkTextInput() {
	args := c.trimmed
	if len(args) < 2 {
		c.add("ERA156", c.cmd+" requires two to six arguments")
		return
	}
	if len(args) > 6 {
		c.add("ERA192", c.cmd+" ignores arguments after its sixth argument")
		args = args[:6]
	}
	if omittedArguments(args) {
		c.add("ERA156", c.cmd+commandArgumentsCannotBeOmitted)
		return
	}
	stringSecond := c.cmd == "TINPUTS" || c.cmd == "TONEINPUTS"
	for i, arg := range args {
		c.checkTextInputArgument(arg, i, stringSecond)
	}
}

func (c *commandCheck) checkTextInputArgument(arg string, i int, stringSecond bool) {
	expectsString := i == 3 || stringSecond && i == 1
	if stringValue, known := c.typeOf(arg); known && stringValue != expectsString {
		c.add("ERA156", fmt.Sprintf("%s argument %d has the wrong type", c.cmd, i+1))
	}
}

func semanticPowerOverflows(base, exponent int) bool {
	return methodPowerOverflows(base, exponent)
}

func timesFactorSyntax(source string, invariant bool) (ignored, malformed bool) {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	end := 0
	if end < len(source) && (source[end] == '+' || source[end] == '-') {
		end++
	}
	digits := func() int {
		count := 0
		for _, r := range source[end:] {
			if r != '.' && (r > 0xffff || !unicode.IsDigit(r)) {
				break
			}
			if r != '.' {
				count++
			}
			end += utf8.RuneLen(r)
		}
		return count
	}
	if digits() == 0 {
		return false, true
	}
	if end < len(source) && (source[end] == 'e' || source[end] == 'E') {
		end++
		if end < len(source) && source[end] == '-' {
			end++
		}
		if digits() == 0 {
			return false, true
		}
	}
	prefix := source[:end]
	_, err := strconv.ParseFloat(prefix, 64)
	var number *strconv.NumError
	if err == nil || errors.As(err, &number) && number.Err == strconv.ErrRange {
		return source[end:] != "", false
	}
	if invariant || !strings.ContainsRune(prefix, '.') {
		return false, true
	}
	return source[end:] != "", false
}

func semanticLiteralMixed(source string) (bool, bool) {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if len(source) >= 2 && strings.EqualFold(source[len(source)-2:], "px") {
		source = model.TrimSyntaxSpace(source[:len(source)-2], model.DefaultSyntaxPolicy())
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return false, false
	}
	node, ok := store.Node(id)
	if !ok {
		return false, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return false, true
	case model.ExprString:
		return true, true
	}
	return false, false
}
