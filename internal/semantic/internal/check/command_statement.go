package check

import (
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkStatementCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	c := newCommandCheck(a, source, record, statement, at)
	switch c.cmd {
	case "ENCODETOUNI":
		c.checkEncodeToUni()
	case "SORTCHARA":
		c.checkSortChara()
	case "HTML_PRINT", "HTML_PRINT_ISLAND", "PLAYSOUND":
		c.checkHTMLPrint()
	case "HTML_TAGSPLIT":
		c.checkHTMLTagSplit()
	case "TOOLTIP_SETCOLOR":
		c.checkTooltipSetColor()
	case "SELECTCASE":
		c.checkSelectCase()
	case "RETURN":
		c.checkReturn()
	case "VARSIZE":
		c.checkVarSize()
	case "STRDATA", "PRINTCPERLINE", "SAVENOS":
		c.checkDataOutputTarget()
	case "FOR":
		c.checkFor()
	}
	c.commit()
}

func (c *commandCheck) checkDataTableOptions() {
	if c.a.config.Engine != "emuera-em" {
		return
	}
	args := c.raw
	invalid := dataTableOptionsInvalidIndex(args)
	if invalid < 0 {
		return
	}
	if c.a.loader.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES") && c.argumentsMayFailConstruction(args[:min(invalid, len(args))]) {
		return
	}
	c.add("ERA156", "DT_COLUMN_OPTIONS requires table and column names followed by DEFAULT and its value")
}

func dataTableOptionsInvalidIndex(args []string) int {
	for index, value := range args {
		value = strings.TrimSpace(value)
		if value == "" || index >= 2 && index%2 == 0 && !strings.EqualFold(value, "DEFAULT") {
			return index
		}
	}
	if len(args) < 4 || len(args)%2 != 0 {
		return len(args)
	}
	return -1
}

func (c *commandCheck) checkEncodeToUni() {
	if size, known := c.variableSizeBound("RESULT"); known && !strings.ContainsAny(c.rest, `{%\`) {
		length := len(utf16.Encode([]rune(c.rest)))
		if length >= size {
			c.add("ERA156", fmt.Sprintf("ENCODETOUNI output needs %d RESULT slots but only %d exist", length+1, size))
		}
	}
}

func (c *commandCheck) checkSortChara() {
	if c.rest == "" {
		return
	}
	args := c.raw
	if c.a.sortDivisionOrder(args[0]) {
		if len(args) > 1 {
			c.add("ERA191", "SORTCHARA ignores source after its order")
		}
		return
	}
	if !c.variable(args[0]) {
		c.add("ERA156", "SORTCHARA argument 1 must be a character variable")
		return
	} else if declaration, known := c.declaration(args[0]); known && !declaration.Character {
		c.add("ERA156", "SORTCHARA argument 1 must be a character variable")
		return
	}
	if len(args) < 2 {
		return
	}
	if !c.a.sortDivisionOrder(args[1]) {
		c.add("ERA156", "SORTCHARA order must be FORWARD or BACK")
		return
	}
	if len(args) > 2 {
		c.add("ERA191", "SORTCHARA ignores source after its order")
	}
}

func (c *commandCheck) checkHTMLPrint() {
	args := c.raw
	if c.rest == "" || len(args) < 1 || len(args) > 2 || omittedArguments(args) {
		c.add("ERA156", c.cmd+" requires a string expression and at most one numeric option")
		return
	}
	if stringValue, known := c.typeOf(args[0]); known && !stringValue {
		c.add("ERA156", c.cmd+" argument 1 must be a string expression")
	}
	if len(args) == 2 {
		if stringValue, known := c.typeOf(args[1]); known && stringValue {
			c.add("ERA156", c.cmd+" argument 2 must be numeric")
		}
	}
}

func (c *commandCheck) checkHTMLTagSplit() {
	args := c.trimmed
	if len(args) == 0 {
		c.add("ERA156", "HTML_TAGSPLIT requires a string expression and at most two output targets")
		return
	}
	if len(args) > 3 {
		c.add("ERA192", "HTML_TAGSPLIT ignores arguments after its third argument")
		args = args[:3]
	}
	if omittedArguments(args) {
		c.add("ERA156", "HTML_TAGSPLIT arguments cannot be omitted")
		return
	}
	if stringValue, known := c.typeOf(args[0]); known && !stringValue {
		c.add("ERA156", "HTML_TAGSPLIT argument 1 must be a string expression")
	}
	if len(args) >= 2 {
		c.checkHTMLTagSplitStringTarget(args[1])
	}
	if len(args) == 3 {
		c.checkHTMLTagSplitNumericTarget(args[2])
	}
}

func (c *commandCheck) checkHTMLTagSplitStringTarget(arg string) {
	decl, known := c.declaration(arg)
	if !c.variable(arg) || known && (decl.Constant || !decl.String || semanticRank(decl.Dimensions) != 1) {
		c.add("ERA156", "HTML_TAGSPLIT argument 2 must be a mutable one-dimensional string array")
	}
}

func (c *commandCheck) checkHTMLTagSplitNumericTarget(arg string) {
	decl, known := c.declaration(arg)
	if !c.variable(arg) || known && (decl.Constant || decl.String) {
		c.add("ERA156", "HTML_TAGSPLIT argument 3 must be a mutable numeric variable")
	}
}

func (c *commandCheck) checkTooltipSetColor() {
	args := c.trimmed
	if len(args) < 2 || omittedArguments(args[:min(len(args), 2)]) {
		c.add("ERA156", "TOOLTIP_SETCOLOR requires foreground and background colors")
		return
	}
	if len(args) > 2 {
		c.add("ERA192", "TOOLTIP_SETCOLOR ignores arguments after its second argument")
		args = args[:2]
	}
	for i, arg := range args {
		if stringValue, known := c.typeOf(arg); known && stringValue {
			c.add("ERA156", fmt.Sprintf("TOOLTIP_SETCOLOR argument %d must be numeric", i+1))
		} else if value, known := c.constant(arg); known && (value < 0 || value > 0xffffff) {
			c.add("ERA156", fmt.Sprintf("TOOLTIP_SETCOLOR argument %d is outside 0..16777215", i+1))
		}
	}
}

func (c *commandCheck) checkSelectCase() {
	if c.rest == "" {
		c.add("ERA156", "SELECTCASE requires an expression")
	}
}

func (c *commandCheck) checkReturn() {
	if c.rest == "" {
		return
	}
	if omittedArguments(c.trimmed) {
		c.add("ERA156", "RETURN values cannot be omitted")
		return
	}
	for i, arg := range c.trimmed {
		if stringValue, known := c.typeOf(arg); known && stringValue {
			c.add("ERA156", fmt.Sprintf("RETURN argument %d must be numeric", i+1))
		}
	}
}

func (c *commandCheck) checkVarSize() {
	name, tail, valid := variableNameToken(c.rest)
	if !valid || startsASCIIDigit(name) {
		c.add("ERA156", "VARSIZE requires an array variable name")
		return
	}
	if model.TrimSyntaxSpace(tail, model.DefaultSyntaxPolicy()) != "" {
		c.add("ERA189", "VARSIZE ignores source after the variable name")
	}
	if c.a.namedSystemScalar(c.a.function, name) || c.a.systemVariablePseudo(c.a.function, name) {
		c.add("ERA156", "VARSIZE requires an array variable name")
		return
	}
	_, known := c.a.namedDeclaration(name)
	if !known {
		_, known = c.a.generatedSystemDeclaration(name)
	}
	if !known && c.a.sourcesComplete && strings.EqualFold(strings.TrimSpace(c.a.config.World), "closed") && !c.a.unknownConditionalVariable(name) {
		c.add("ERA156", fmt.Sprintf("VARSIZE cannot name an undeclared variable %q", name))
	}
}

func (c *commandCheck) checkDataOutputTarget() {
	args := c.trimmed
	if len(args) == 0 {
		return
	}
	if len(args) > 1 {
		c.add("ERA192", c.cmd+" ignores arguments after its first argument")
	}
	argument := c.argument(args[0])
	decl, known := c.a.argumentDeclaration(argument)
	if model.TrimSyntaxSpace(args[0], model.DefaultSyntaxPolicy()) == "" || !semanticVariable(argument) {
		kind := "numeric"
		if c.cmd == "STRDATA" {
			kind = "string"
		}
		c.add("ERA156", c.cmd+" requires at most one mutable "+kind+" variable target")
	} else if known && (decl.Constant || decl.String != (c.cmd == "STRDATA")) {
		kind := "numeric"
		if c.cmd == "STRDATA" {
			kind = "string"
		}
		c.add("ERA156", c.cmd+" requires a mutable "+kind+" variable target")
	}
}

func (c *commandCheck) checkFor() {
	args := c.trimmed
	if len(args) < 3 {
		c.add("ERA156", "FOR requires variable, start, end, and at most one optional step")
		return
	}
	if len(args) > 4 {
		c.add("ERA192", "FOR ignores arguments after its fourth argument")
		args = args[:4]
	}
	typesAdmitted := true
	for _, index := range []int{0, 2, 3} {
		if index >= len(args) || model.TrimSyntaxSpace(args[index], model.DefaultSyntaxPolicy()) == "" {
			continue
		}
		if stringValue, known := c.typeOf(args[index]); known && stringValue {
			typesAdmitted = false
			break
		}
	}
	if typesAdmitted && c.argumentsMayFailConstruction(args) {
		return
	}
	decl, known := c.declaration(args[0])
	if !c.variable(args[0]) {
		c.add("ERA156", "FOR requires an assignable variable target")
	} else if (known && (decl.Constant || decl.String || decl.Character)) || c.isCharacterSystemVariable(c.argument(args[0]).Actual.Name) {
		c.add("ERA156", "FOR requires a mutable numeric variable target")
	}
	if model.TrimSyntaxSpace(args[2], model.DefaultSyntaxPolicy()) == "" {
		c.add("ERA156", "FOR requires an end expression")
	}
	for i := 1; i < len(args); i++ {
		if i != 2 && model.TrimSyntaxSpace(args[i], model.DefaultSyntaxPolicy()) == "" {
			continue
		}
		if stringValue, known := c.typeOf(args[i]); known && stringValue {
			c.add("ERA156", fmt.Sprintf("FOR argument %d must be numeric", i+1))
		}
	}
}

func variableNameToken(source string) (string, string, bool) {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if source == "" {
		return "", "", false
	}
	end := 0
	for end < len(source) {
		r, size := utf8.DecodeRuneInString(source[end:])
		if model.IsSyntaxSpace(r) || strings.ContainsRune(`@:$[](){},+-*/%!=<>&|?#{}`, r) {
			break
		}
		end += size
	}
	if end == 0 {
		return "", source, false
	}
	return source[:end], source[end:], true
}

func startsASCIIDigit(value string) bool {
	return value != "" && value[0] >= '0' && value[0] <= '9'
}
