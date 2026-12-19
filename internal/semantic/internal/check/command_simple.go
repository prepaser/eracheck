package check

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

var (
	semanticNumericDefault = semanticNameSet(`
		IF ELSEIF SIF WHILE REPEAT LOOP ASSERT PRINT_ABL PRINT_TALENT PRINT_MARK PRINT_EXP PRINT_PALAM CUPCHECK
		LOADDATA REDRAW CALLTRAIN DOTRAIN RESET_STAIN FORCEKANA SKIPDISP SKIPLOG CLEARLINE DELDATA
		TOOLTIP_SETDELAY TOOLTIP_SETDURATION SETSOUNDVOLUME SETBGMVOLUME TOOLTIP_SETFONTSIZE TOOLTIP_CUSTOM
		TOOLTIP_FORMAT TOOLTIP_IMG`)
	semanticNullableNumeric = semanticNameSet(`FONTSTYLE RANDOMIZE INPUTMOUSEKEY AWAIT`)
	semanticRequiredString  = semanticNameSet(`LOADCHARA LOADVAR PLAYBGM TOOLTIP_SETFONT`)
	semanticNullableString  = semanticNameSet(`SETFONT`)
	semanticNullableAny     = semanticNameSet(`BREAKBUTTON`)
	semanticRequiredRaw     = semanticNameSet(`BEGIN FORCE_BEGIN CALLEVENT CUSTOMDRAWLINE DRAWLINEFORM SETBGIMAGE REMOVEBGIMAGE SETCOLORBYNAME SETBGCOLORBYNAME ALIGNMENT`)
	semanticVoidCommands    = semanticNameSet(`
		ELSE ENDIF CASEELSE ENDSELECT REND NEXT WEND DO CATCH ENDCATCH TRYGOTOLIST TRYCALLLIST TRYJUMPLIST
		ENDFUNC DATALIST ENDLIST ENDDATA NOSKIP ENDNOSKIP PRINT_ITEM PRINT_SHOPITEM DRAWLINE UPCHECK
		ADDDEFCHARA QUIT CLEARTEXTBOX STOPCALLTRAIN DELALLCHARA GETTIME QUIT_AND_RESTART FORCE_QUIT
		FORCE_QUIT_AND_RESTART HTML_PRINT_ISLAND_CLEAR DEBUGCLEAR WAIT WAITANYKEY FORCEWAIT ADDVOIDCHARA
		RESETCOLOR RESETBGCOLOR CLEARBGIMAGE FONTBOLD FONTITALIC FONTREGULAR INITRAND DUMPRAND SAVEGLOBAL
		LOADGLOBAL RESETDATA RESETGLOBAL INPUTANY STOPSOUND STOPBGM UPDATECHECK SAVEGAME LOADGAME RESTART
		BREAK CONTINUE`)
)

func semanticNameSet(source string) map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Fields(source) {
		out[name] = true
	}
	return out
}

func (a *Checker) checkSimpleCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	c := newCommandCheck(a, source, record, statement, at)
	switch {
	case runtimelex.PrintDataCommand(c.cmd):
		c.checkPrintData()
	case semanticNumericDefault[c.cmd]:
		c.checkRequiredNumeric()
	case semanticNullableNumeric[c.cmd]:
		c.checkOptionalNumeric()
	case semanticRequiredString[c.cmd] || semanticNullableString[c.cmd]:
		c.checkStringArgument()
	case semanticNullableAny[c.cmd]:
		c.checkOptionalArgument()
	case semanticRequiredRaw[c.cmd]:
		c.checkRequiredRaw()
	case semanticVoidCommands[c.cmd]:
		c.checkVoidCommand()
	}
	c.commit()
}

func (c *commandCheck) checkPrintData() {
	if len(c.trimmed) == 0 {
		return
	}
	if len(c.trimmed) > 1 {
		c.add("ERA192", c.cmd+commandIgnoresAfterFirst)
	}
	argument := c.argument(c.trimmed[0])
	declaration, known := c.a.argumentDeclaration(argument)
	if model.TrimSyntaxSpace(c.trimmed[0], model.DefaultSyntaxPolicy()) == "" || !semanticVariable(argument) {
		c.add("ERA156", c.cmd+" requires at most one mutable numeric variable target")
	} else if known && (declaration.Constant || declaration.String) {
		c.add("ERA156", c.cmd+" requires a mutable numeric variable target")
	}
}

func (c *commandCheck) checkRequiredNumeric() {
	if len(c.trimmed) == 0 {
		c.add("ERA184", c.cmd+" omits its numeric expression; Emuera substitutes zero")
		return
	}
	if len(c.trimmed) > 1 {
		c.add("ERA192", c.cmd+commandIgnoresAfterFirst)
	}
	if model.TrimSyntaxSpace(c.trimmed[0], model.DefaultSyntaxPolicy()) == "" {
		c.add("ERA156", c.cmd+commandRequiresNumeric)
		return
	}
	if value := c.argument(c.trimmed[0]); value.ValueKnown && value.ValueString {
		c.add("ERA156", c.cmd+commandRequiresNumeric)
		return
	}
	value, known := c.constant(c.trimmed[0])
	if !known {
		return
	}
	c.checkRequiredNumericValue(value)
}

func (c *commandCheck) checkRequiredNumericValue(value int) {
	for _, check := range []func(int) bool{
		c.checkTooltipDelay, c.checkCallTrain, c.checkDoTrain, c.checkDataSlot,
		c.checkResetStain, c.checkClearLine, c.checkVolume,
	} {
		if check(value) {
			return
		}
	}
}

func (c *commandCheck) checkTooltipDelay(value int) bool {
	if (c.cmd == "TOOLTIP_SETDELAY" || c.cmd == "TOOLTIP_SETDURATION") && (value < 0 || value > math.MaxInt32) {
		c.add("ERA156", c.cmd+" argument is outside 0..2147483647")
		return true
	}
	return false
}

func (c *commandCheck) checkCallTrain(value int) bool {
	if c.cmd != "CALLTRAIN" {
		return false
	}
	if value < 0 {
		c.add("ERA156", "CALLTRAIN argument cannot be negative")
		return true
	}
	if size, known := c.variableSizeBound("SELECTCOM"); known && value >= size {
		c.add("ERA156", fmt.Sprintf("CALLTRAIN argument is outside SELECTCOM size %d", size))
		return true
	}
	return false
}

func (c *commandCheck) checkDoTrain(value int) bool {
	if c.cmd != "DOTRAIN" {
		return false
	}
	if value < 0 {
		c.add("ERA156", "DOTRAIN argument cannot be negative")
		return true
	}
	if size, known := c.variableSizeBound("TRAINNAME"); known && value >= size {
		c.add("ERA156", fmt.Sprintf("DOTRAIN argument is outside TRAINNAME size %d", size))
		return true
	}
	return false
}

func (c *commandCheck) variableSizeBound(name string) (int, bool) {
	if bounds, ok := c.a.loader.VariableSizeFacts.Bounds[name]; ok && len(bounds) != 0 {
		return bounds[0], true
	}
	if c.a.loader.VariableSizeFacts.Forbidden[name] {
		return 0, true
	}
	return 0, false
}

func (c *commandCheck) checkDataSlot(value int) bool {
	if (c.cmd == "LOADDATA" || c.cmd == "DELDATA") && (value < 0 || int64(value) > math.MaxInt32) {
		c.add("ERA156", c.cmd+" slot is outside 0..2147483647")
		return true
	}
	return false
}

func (c *commandCheck) checkResetStain(value int) bool {
	if c.cmd == "RESET_STAIN" && (value < 0 || value >= math.MaxInt32) {
		c.add("ERA156", "RESET_STAIN argument cannot identify a character slot")
		return true
	}
	return false
}

func (c *commandCheck) checkClearLine(value int) bool {
	if c.cmd == "CLEARLINE" && value <= 0 {
		c.add("ERA193", "CLEARLINE has a non-positive literal line count")
		return true
	}
	return false
}

func (c *commandCheck) checkVolume(value int) bool {
	if (c.cmd == "SETSOUNDVOLUME" || c.cmd == "SETBGMVOLUME") && (value < 0 || value > 100) {
		c.add("ERA193", c.cmd+" has a literal volume outside the reference range 0..100")
		return true
	}
	return false
}

func (c *commandCheck) checkOptionalNumeric() {
	if len(c.trimmed) == 0 {
		return
	}
	if len(c.trimmed) > 1 {
		c.add("ERA192", c.cmd+commandIgnoresAfterFirst)
	}
	if model.TrimSyntaxSpace(c.trimmed[0], model.DefaultSyntaxPolicy()) == "" {
		c.add("ERA156", c.cmd+" requires a numeric expression when an argument is supplied")
		return
	}
	if value := c.argument(c.trimmed[0]); value.ValueKnown && value.ValueString {
		c.add("ERA156", c.cmd+commandRequiresNumeric)
		return
	}
	if value, known := c.constant(c.trimmed[0]); known {
		c.checkOptionalNumericValue(value)
	}
}

func (c *commandCheck) checkOptionalNumericValue(value int) {
	if c.cmd == "AWAIT" && (value < 0 || value > 10000) {
		c.add("ERA156", "AWAIT argument is outside 0..10000")
	} else if c.cmd == "FONTSTYLE" && value&^15 != 0 {
		c.add("ERA193", fmt.Sprintf("FONTSTYLE ignores bits outside 0..15; effective style is %d", value&15))
	}
}

func (c *commandCheck) checkStringArgument() {
	required := semanticRequiredString[c.cmd]
	if len(c.trimmed) == 0 {
		if required {
			c.add("ERA156", c.cmd+commandRequiresString)
		}
		return
	}
	if required && model.TrimSyntaxSpace(c.trimmed[0], model.DefaultSyntaxPolicy()) == "" {
		c.add("ERA156", c.cmd+commandRequiresString)
		return
	}
	if len(c.trimmed) > 1 {
		c.add("ERA192", c.cmd+commandIgnoresAfterFirst)
	}
	if model.TrimSyntaxSpace(c.trimmed[0], model.DefaultSyntaxPolicy()) == "" {
		message := c.cmd + commandRequiresString
		if !required {
			message += " when an argument is supplied"
		}
		c.add("ERA156", message)
	} else if value := c.argument(c.trimmed[0]); value.ValueKnown && !value.ValueString {
		c.add("ERA156", c.cmd+commandRequiresString)
	}
}

func (c *commandCheck) checkOptionalArgument() {
	if len(c.trimmed) > 1 {
		c.add("ERA192", c.cmd+commandIgnoresAfterFirst)
	}
	if len(c.trimmed) > 0 && model.TrimSyntaxSpace(c.trimmed[0], model.DefaultSyntaxPolicy()) == "" {
		c.add("ERA156", c.cmd+" cannot omit its first supplied argument")
	}
}

func (c *commandCheck) checkRequiredRaw() {
	if c.rest == "" {
		c.add("ERA156", c.cmd+" requires an argument")
		return
	}
	switch c.cmd {
	case "BEGIN", "FORCE_BEGIN":
		c.checkBegin()
	case "ALIGNMENT":
		c.checkAlignment()
	case "SETCOLORBYNAME", "SETBGCOLORBYNAME":
		c.checkNamedColor()
	case "SETBGIMAGE":
		c.checkBackgroundImage()
	case "REMOVEBGIMAGE":
		c.checkRemoveBackgroundImage()
	}
}

func (c *commandCheck) checkBegin() {
	if valid, certain := validBeginKeyword(c.rest, c.a.loader.Runtime); !valid && certain {
		c.add("ERA156", c.cmd+" requires TITLE, FIRST, SHOP, TRAIN, ABLUP, AFTERTRAIN, or TURNEND")
	}
}

func (c *commandCheck) checkAlignment() {
	if valid, certain := validRawKeyword(c.rest, c.a.loader.Runtime, "LEFT", "CENTER", "RIGHT"); !valid && certain {
		c.add("ERA156", "ALIGNMENT must be LEFT, CENTER, or RIGHT")
	}
}

func (c *commandCheck) checkNamedColor() {
	if strings.EqualFold(c.rest, "transparent") {
		c.add("ERA156", c.cmd+" does not support transparent")
	} else if !contracts.KnownColor(c.rest) || c.a.config.Engine == "emuera-1824" && !contracts.LegacyKnownColor(c.rest) {
		c.add("ERA156", c.cmd+" requires a System.Drawing known color name")
	}
}

func (c *commandCheck) checkBackgroundImage() {
	if len(c.raw) > 3 {
		c.add("ERA192", "SETBGIMAGE ignores arguments after its third argument")
	}
	for i := 1; i < len(c.raw) && i < 3; i++ {
		if invalidPlainFormInteger(c.raw[i]) {
			c.add("ERA156", fmt.Sprintf("SETBGIMAGE argument %d is not a signed 64-bit integer", i+1))
		}
	}
}

func (c *commandCheck) checkRemoveBackgroundImage() {
	if len(c.raw) > 1 {
		c.add("ERA192", "REMOVEBGIMAGE ignores arguments after its first argument")
	}
}

func (c *commandCheck) checkVoidCommand() {
	if c.rest != "" {
		c.add("ERA192", c.cmd+" ignores source because it does not accept arguments")
	}
}

func semanticVariable(argument model.Argument) bool {
	return argument.Parsed && (argument.Actual.Kind == model.ActualName || argument.Actual.Kind == model.ActualElement || argument.Actual.Kind == model.ActualWholeArray)
}

func validRawKeyword(value string, settings model.RuntimeSettings, allowed ...string) (bool, bool) {
	value = model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy())
	if !settings.Loaded || settings.IgnoreCase == model.TriEnabled {
		for _, candidate := range allowed {
			if strings.EqualFold(value, candidate) {
				return true, true
			}
		}
		return false, true
	}
	if settings.IgnoreCase == model.TriUnknown {
		for _, candidate := range allowed {
			if value == candidate {
				return true, true
			}
			if strings.EqualFold(value, candidate) {
				return true, false
			}
		}
		return false, true
	}
	for _, candidate := range allowed {
		if value == candidate {
			return true, true
		}
	}
	return false, true
}

func validBeginKeyword(value string, settings model.RuntimeSettings) (bool, bool) {
	switch settings.Engine {
	case "emuera-em":
		settings.IgnoreCase = model.TriDisabled
	case "emuera-1824":
		if settings.IgnoreCase == model.TriDisabled || settings.CompatiFunctionNoignoreCase == model.TriEnabled {
			settings.IgnoreCase = model.TriDisabled
		} else if settings.CompatiFunctionNoignoreCase == model.TriUnknown {
			settings.IgnoreCase = model.TriUnknown
		}
	default:
		if settings.IgnoreCase != model.TriDisabled && settings.CompatiFunctionNoignoreCase != model.TriEnabled {
			settings.IgnoreCase = model.TriUnknown
		} else {
			settings.IgnoreCase = model.TriDisabled
		}
	}
	return validRawKeyword(value, settings, "TITLE", "FIRST", "SHOP", "TRAIN", "ABLUP", "AFTERTRAIN", "TURNEND")
}

func invalidPlainFormInteger(source string) bool {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if source == "" {
		return true
	}
	if strings.ContainsAny(source, `{%\`) {
		return false
	}
	_, err := strconv.ParseInt(source, 10, 64)
	return err != nil
}
