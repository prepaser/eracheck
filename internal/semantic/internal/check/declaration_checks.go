package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type DeclarationOutcome struct {
	DimensionsReached         int
	DimensionsComplete        bool
	DimensionReductionReached bool
	InitializersConstructed   int
	InitializersReduced       int
	InitializerComplete       bool
	ConstructionFailed        bool
	ConstructionCallsReached  int
	ConstructionCheckedCalls  []int
	SizeReductionReached      bool
	AdmissionUnknown          bool
	InitializersPossible      int
	DimensionsPossible        int
	Dimensions                []int
	SizeValue                 int
	SizeValueKnown            bool
}

type PrivateReduction struct {
	State   uint8
	Value   int
	Known   bool
	String  bool
	Fault   string
	Missing int
}

const (
	ConstructionValid = iota
	ConstructionMissingName
	ConstructionUncertain
	ConstructionRank
	ConstructionConstWrite
	ConstructionMissingMethod
)

const (
	PrivateUnknown uint8 = iota
	PrivateSingle
	PrivateDynamic
	PrivateFault
)

type privateReducer interface {
	PrivateReductionActive() bool
	ReducePrivate(string, bool) PrivateReduction
	WidenPrivateRemaining(model.DeclarationSyntax, int, int)
}

func (c *declarationCheck) privateReduction(source string, dimension bool, code string) (PrivateReduction, bool, bool) {
	r, ok := c.evaluator.(privateReducer)
	if !ok || !r.PrivateReductionActive() {
		return PrivateReduction{}, false, true
	}
	result := r.ReducePrivate(source, dimension)
	switch {
	case result.Missing == 1:
		c.invalid(code, c.command()+" expression refers to an unresolved identifier")
		return result, true, false
	case result.Missing == 2 || result.State == PrivateUnknown:
		c.outcome.AdmissionUnknown = true
		c.valid = false
		return result, true, false
	case result.State == PrivateFault:
		if result.Fault != "" {
			c.invalid(code, c.command()+" constant expression fails: "+result.Fault)
		} else {
			c.valid = false
		}
		return result, true, false
	case result.State == PrivateDynamic:
		c.invalid(code, c.command()+" expression must be a compile-time term")
		return result, true, false
	}
	return result, true, true
}

type declarationCheck struct {
	outcome     DeclarationOutcome
	at          model.Location
	declaration model.DeclarationSyntax
	private     bool
	evaluator   model.DeclarationEvaluator
	valid       bool
	delta       []model.DiagnosticCandidate
}

func CheckDeclaration(at model.Location, declaration model.DeclarationSyntax, private bool, evaluator model.DeclarationEvaluator) ([]model.DiagnosticCandidate, bool) {
	issues, valid, _ := CheckDeclarationOutcome(at, declaration, private, evaluator)
	return issues, valid
}

func CheckDeclarationOutcome(at model.Location, declaration model.DeclarationSyntax, private bool, evaluator model.DeclarationEvaluator) ([]model.DiagnosticCandidate, bool, DeclarationOutcome) {
	if !declaration.Recognized {
		return nil, true, DeclarationOutcome{}
	}
	c := declarationCheck{at: at, declaration: declaration, private: private, evaluator: evaluator, valid: true}
	if c.isLocalSize() {
		c.checkLocalSize()
		return c.delta, c.valid, c.outcome
	}
	if c.command() != "#DIM" && c.command() != "#DIMS" {
		return c.delta, c.valid, c.outcome
	}
	if model.TrimSyntaxSpace(c.declaration.Name, model.DefaultSyntaxPolicy()) == "" {
		c.invalid("ERA170", c.command()+" requires a variable name")
		return c.delta, c.valid, c.outcome
	}
	if !model.IsVariableIdentifier(c.declaration.Name) {
		c.invalid("ERA170", fmt.Sprintf("%s has an invalid variable name %q", c.command(), c.declaration.Name))
		return c.delta, c.valid, c.outcome
	}
	if c.private && !model.IsPrivateVariableIdentifier(c.declaration.Name) {
		c.invalid("ERA170", fmt.Sprintf("%s has an invalid private variable name %q", c.command(), c.declaration.Name))
		return c.delta, c.valid, c.outcome
	}
	if !c.private {
		if evaluator, ok := c.evaluator.(interface{ ReservedIdentifier(string) bool }); ok && evaluator.ReservedIdentifier(c.declaration.Name) {
			c.invalid("ERA170", fmt.Sprintf("%s variable name %q is reserved", c.command(), c.declaration.Name))
			return c.delta, c.valid, c.outcome
		}
	} else if evaluator, ok := c.evaluator.(interface{ ReservedPrivateIdentifier(string) bool }); ok && evaluator.ReservedPrivateIdentifier(c.declaration.Name) {
		c.invalid("ERA170", fmt.Sprintf("%s variable name %q is reserved", c.command(), c.declaration.Name))
		return c.delta, c.valid, c.outcome
	}
	if c.declaration.UnexpectedSource {
		c.invalid("ERA170", c.command()+" has unexpected source after the variable name")
		return c.delta, c.valid, c.outcome
	}
	c.checkModifiers()
	c.checkConflicts()
	if !c.valid {
		return c.delta, c.valid, c.outcome
	}
	if c.declaration.Has(model.DeclarationRef) {
		c.checkRefDimensions()
	} else {
		c.checkDimensions()
	}
	if !c.valid {
		return c.delta, c.valid, c.outcome
	}
	c.outcome.DimensionsComplete = true
	c.checkShape()
	if c.valid {
		c.checkInitializer()
	}
	if c.valid && !c.declaration.Has(model.DeclarationRef) {
		c.checkTotalDimensions()
	}
	if c.valid && DeclarationRequiresBinarySave(c.declaration, c.private) {
		if evaluator, ok := c.evaluator.(interface{ BinarySaveMode() model.TriState }); ok && evaluator.BinarySaveMode() == model.TriDisabled {
			c.invalid("ERA170", c.command()+" SAVEDATA declaration requires binary save format")
		}
	}
	return c.delta, c.valid, c.outcome
}

func DeclarationRequiresBinarySave(declaration model.DeclarationSyntax, private bool) bool {
	return !private && declaration.Has(model.DeclarationSaveData) &&
		(declaration.Has(model.DeclarationCharaData) || declaration.Command == "#DIMS" && declaration.DimensionCount > 1)
}

func (c *declarationCheck) command() string { return c.declaration.Command }

func (c *declarationCheck) invalid(code, message string) {
	c.delta = append(c.delta, model.DiagnosticCandidate{At: c.at, Code: code, Message: message})
	c.valid = false
}

func (c *declarationCheck) integer(source string) (int, bool) {
	if c.evaluator == nil {
		return 0, false
	}
	return c.evaluator.Integer(source)
}

func (c *declarationCheck) stringType(source string) (bool, bool) {
	if c.evaluator == nil {
		return false, false
	}
	return c.evaluator.StringType(source)
}

func (c *declarationCheck) checkArithmetic(source, code string) bool {
	if model.ExpressionHasUnexpectedTrailingSource(source) {
		c.invalid(code, c.command()+" constant expression has unexpected trailing source")
		return false
	}
	if evaluator, ok := c.evaluator.(interface{ MetadataArithmeticFault(string) string }); ok {
		if fault := evaluator.MetadataArithmeticFault(source); fault != "" {
			c.invalid(code, c.command()+" constant expression fails: "+fault)
			return false
		}
		return true
	}
	if evaluator, ok := c.evaluator.(interface{ EagerArithmeticFault(string) string }); ok {
		if fault := evaluator.EagerArithmeticFault(source); fault != "" {
			c.invalid(code, c.command()+" constant expression fails: "+fault)
			return false
		}
		return true
	}
	if evaluator, ok := c.evaluator.(interface{ ArithmeticFault(string) string }); ok {
		if fault := evaluator.ArithmeticFault(source); fault != "" {
			c.invalid(code, c.command()+" constant expression fails: "+fault)
			return false
		}
	}
	return true
}

func (c *declarationCheck) isLocalSize() bool {
	return c.command() == "#LOCALSIZE" || c.command() == "#LOCALSSIZE"
}

func (c *declarationCheck) checkLocalSize() {
	if c.declaration.Size == "" {
		c.invalid("ERA057", c.command()+" requires a size expression")
		return
	}
	if model.ExpressionContainsNativeInvalidNumericLiteral(c.declaration.Size) {
		c.invalid("ERA151", c.command()+" size has an invalid numeric expression")
		return
	}
	if model.ExpressionHasUnexpectedTrailingSource(c.declaration.Size) {
		c.invalid("ERA151", c.command()+" constant expression has unexpected trailing source")
		return
	}
	if evaluator, ok := c.evaluator.(interface{ ConstructionFault(string) bool }); ok && evaluator.ConstructionFault(c.declaration.Size) {
		c.constructionFault(c.declaration.Size, "ERA151")
		return
	}
	if stringValue, known := c.stringType(c.declaration.Size); known {
		if stringValue {
			c.invalid("ERA151", c.command()+" size must be numeric")
			return
		}
	} else if _, ok := c.evaluator.(interface{ ConstructionFault(string) bool }); ok {
		return
	}
	c.outcome.SizeReductionReached = true
	if reduced, active, ok := c.privateReduction(c.declaration.Size, true, "ERA151"); active {
		if !ok {
			return
		}
		if !reduced.Known {
			c.valid = false
			c.outcome.AdmissionUnknown = true
			return
		}
		c.outcome.SizeValue, c.outcome.SizeValueKnown = reduced.Value, true
		if reduced.String || reduced.Value < 1 {
			c.invalid("ERA151", c.command()+" size must be positive")
			return
		}
		if reduced.Value >= 1<<31-1 {
			c.invalid("ERA151", c.command()+" size exceeds Emuera's supported range")
		}
		return
	}
	if !c.checkArithmetic(c.declaration.Size, "ERA151") {
		return
	}
	if evaluator, ok := c.evaluator.(interface{ ReductionFault(string) bool }); ok && evaluator.ReductionFault(c.declaration.Size) {
		c.valid = false
		return
	}
	if evaluator, ok := c.evaluator.(interface{ KnownNonconstant(string) bool }); ok && evaluator.KnownNonconstant(c.declaration.Size) {
		c.invalid("ERA151", c.command()+" size must be a compile-time term")
		return
	}
	if value, known := c.integer(c.declaration.Size); known && value < 1 {
		c.invalid("ERA151", c.command()+" size must be positive")
		return
	}
	if value, known := c.integer(c.declaration.Size); known && value >= 1<<31-1 {
		c.invalid("ERA151", c.command()+" size exceeds Emuera's supported range")
	}
}

func (c *declarationCheck) checkModifiers() {
	modifiers := []struct {
		name string
		flag model.DeclarationModifier
	}{
		{"CONST", model.DeclarationConst}, {"REF", model.DeclarationRef},
		{"DYNAMIC", model.DeclarationDynamic}, {"STATIC", model.DeclarationStatic},
		{"SAVEDATA", model.DeclarationSaveData},
		{"CHARADATA", model.DeclarationCharaData},
	}
	for _, modifier := range modifiers {
		if c.declaration.RepeatedModifiers&modifier.flag != 0 {
			c.invalid("ERA170", fmt.Sprintf("%s repeats the %s modifier", c.command(), modifier.name))
		}
	}
	for _, modifier := range []struct {
		name string
		flag model.DeclarationModifier
	}{{"DYNAMIC", model.DeclarationDynamic}, {"STATIC", model.DeclarationStatic}} {
		if c.declaration.Has(modifier.flag) && !c.private {
			c.invalid("ERA170", fmt.Sprintf("%s is only valid for function-local declarations", modifier.name))
		}
	}
	for _, modifier := range []struct {
		name string
		flag model.DeclarationModifier
	}{{"GLOBAL", model.DeclarationGlobal}, {"SAVEDATA", model.DeclarationSaveData}, {"CHARADATA", model.DeclarationCharaData}} {
		if c.declaration.Has(modifier.flag) && c.private {
			c.invalid("ERA170", fmt.Sprintf("%s is not valid for function-local declarations", modifier.name))
		}
	}
}

func (c *declarationCheck) checkConflicts() {
	conflicts := []struct {
		leftName, rightName string
		left, right         model.DeclarationModifier
	}{
		{"CONST", "REF", model.DeclarationConst, model.DeclarationRef},
		{"CONST", "DYNAMIC", model.DeclarationConst, model.DeclarationDynamic},
		{"CONST", "GLOBAL", model.DeclarationConst, model.DeclarationGlobal},
		{"CONST", "SAVEDATA", model.DeclarationConst, model.DeclarationSaveData},
		{"CONST", "CHARADATA", model.DeclarationConst, model.DeclarationCharaData},
		{"REF", "STATIC", model.DeclarationRef, model.DeclarationStatic},
		{"REF", "GLOBAL", model.DeclarationRef, model.DeclarationGlobal},
		{"REF", "SAVEDATA", model.DeclarationRef, model.DeclarationSaveData},
		{"REF", "CHARADATA", model.DeclarationRef, model.DeclarationCharaData},
		{"DYNAMIC", "STATIC", model.DeclarationDynamic, model.DeclarationStatic},
		{"DYNAMIC", "CHARADATA", model.DeclarationDynamic, model.DeclarationCharaData},
		{"STATIC", "GLOBAL", model.DeclarationStatic, model.DeclarationGlobal},
		{"STATIC", "SAVEDATA", model.DeclarationStatic, model.DeclarationSaveData},
		{"STATIC", "CHARADATA", model.DeclarationStatic, model.DeclarationCharaData},
		{"GLOBAL", "CHARADATA", model.DeclarationGlobal, model.DeclarationCharaData},
	}
	for _, conflict := range conflicts {
		if c.declaration.Has(conflict.left) && c.declaration.Has(conflict.right) {
			c.invalid("ERA170", fmt.Sprintf("%s cannot combine %s and %s", c.command(), conflict.leftName, conflict.rightName))
		}
	}
}

func (c *declarationCheck) checkShape() {
	dimensionCount := c.declaration.DimensionCount
	if dimensionCount > 3 {
		c.invalid("ERA170", c.command()+" cannot declare more than three dimensions")
	}
	if c.declaration.Has(model.DeclarationCharaData) && dimensionCount > 2 {
		c.invalid("ERA170", c.command()+" CHARADATA cannot declare more than two dimensions")
	}
	if c.declaration.Has(model.DeclarationConst) && !c.declaration.HasInitializer {
		c.invalid("ERA170", c.command()+" CONST requires an initializer")
	}
}

func (c *declarationCheck) checkInitializer() {
	if !c.declaration.HasInitializer {
		return
	}
	if c.declaration.Has(model.DeclarationRef) {
		c.invalid("ERA170", c.command()+" REF cannot have an initializer")
		return
	}
	if c.declaration.Has(model.DeclarationCharaData) {
		c.invalid("ERA170", c.command()+" CHARADATA cannot have an initializer")
		return
	}
	if c.declaration.DimensionCount > 1 {
		c.invalid("ERA170", c.command()+" multidimensional array cannot have an initializer")
		return
	}
	valueCount := c.initializerValueCount()
	if !c.checkInitializerSyntax(valueCount) {
		return
	}
	c.outcome.InitializerComplete = true
	c.checkInitializerCount(valueCount)
	if c.valid {
		c.checkInitializerValues(valueCount)
	}
}

func (c *declarationCheck) initializerValueCount() int {
	return InitializerCount(c.declaration)
}

func InitializerCount(declaration model.DeclarationSyntax) int {
	count := declaration.InitializerCount
	if count > 0 && strings.TrimSpace(declaration.Initializer(count-1)) == "" {
		count--
	}
	return count
}

func (c *declarationCheck) checkInitializerSyntax(valueCount int) bool {
	if valueCount == 0 {
		c.invalid("ERA170", c.command()+" initializer cannot be empty")
		return false
	}
	index := 0
	c.declaration.EachInitializer(func(value string) bool {
		if index >= valueCount {
			return false
		}
		index++
		if strings.TrimSpace(value) == "" {
			c.outcome.InitializersConstructed++
			return true
		}
		if model.ExpressionContainsNativeInvalidNumericLiteral(value) {
			c.invalid("ERA170", c.command()+" initializer has an invalid numeric expression")
			return false
		}
		if model.ExpressionHasUnexpectedTrailingSource(value) {
			c.invalid("ERA170", c.command()+" constant expression has unexpected trailing source")
			return false
		}
		c.outcome.InitializersConstructed++
		if evaluator, ok := c.evaluator.(interface{ ConstructionPreflight(string) (int, []int) }); ok {
			status, calls := evaluator.ConstructionPreflight(value)
			if status != ConstructionValid {
				if status == ConstructionUncertain {
					c.valid = false
					c.outcome.AdmissionUnknown = true
					c.outcome.InitializersPossible = valueCount
					if reducer, ok := c.evaluator.(privateReducer); ok && reducer.PrivateReductionActive() {
						reducer.WidenPrivateRemaining(c.declaration, c.declaration.DimensionCount, 0)
					}
					return false
				}
				c.outcome.ConstructionFailed = true
				c.outcome.ConstructionCheckedCalls = calls
				switch status {
				case ConstructionMissingName:
					c.invalid("ERA170", c.command()+" expression refers to an unresolved identifier")
				case ConstructionConstWrite:
					c.invalid("ERA170", c.command()+" expression cannot modify a constant variable")
				case ConstructionRank:
					c.invalid("ERA170", c.command()+" expression has an invalid array selector")
				default:
					c.valid = false
				}
				return false
			}
		}
		if evaluator, ok := c.evaluator.(interface{ ConstructionFault(string) bool }); ok && evaluator.ConstructionFault(value) {
			c.constructionFault(value, "ERA170")
			return false
		}
		return true
	})
	return c.valid
}

func (c *declarationCheck) checkInitializerValues(valueCount int) {
	index := 0
	c.declaration.EachInitializer(func(value string) bool {
		if index >= valueCount {
			return false
		}
		index++
		c.outcome.InitializersReduced++
		if strings.TrimSpace(value) == "" {
			c.invalid("ERA170", c.command()+" initializer cannot omit a value")
			return false
		}
		if reduced, active, ok := c.privateReduction(value, false, "ERA170"); active {
			if !ok {
				if c.outcome.AdmissionUnknown {
					c.outcome.InitializersPossible = valueCount
					c.evaluator.(privateReducer).WidenPrivateRemaining(c.declaration, c.declaration.DimensionCount, index)
				}
				return false
			}
			if reduced.String != (c.command() == "#DIMS") {
				c.invalid("ERA170", c.command()+" initializer value has the wrong type")
				return false
			}
			return true
		}
		if !c.checkArithmetic(value, "ERA170") {
			return false
		}
		if evaluator, ok := c.evaluator.(interface{ ReductionFault(string) bool }); ok && evaluator.ReductionFault(value) {
			c.valid = false
			return false
		}
		if evaluator, ok := c.evaluator.(interface{ KnownNonconstant(string) bool }); ok && evaluator.KnownNonconstant(value) {
			c.invalid("ERA170", c.command()+" initializer must be a compile-time term")
			return false
		}
		if stringValue, known := c.stringType(value); known && stringValue != (c.command() == "#DIMS") {
			c.invalid("ERA170", c.command()+" initializer value has the wrong type")
			return false
		}
		return true
	})
}

func (c *declarationCheck) checkInitializerCount(valueCount int) {
	if valueCount > 0 && c.declaration.DimensionCount == 1 {
		size, known := c.integer(c.declaration.Dimension(0))
		if len(c.outcome.Dimensions) == 1 {
			size, known = c.outcome.Dimensions[0], true
		}
		if known && size > 0 {
			if valueCount > size {
				c.invalid("ERA170", c.command()+" initializer has more values than the declared size")
			} else if c.declaration.Has(model.DeclarationConst) && valueCount != size {
				c.invalid("ERA170", c.command()+" CONST initializer count must equal the declared size")
			}
		}
	}
}

func (c *declarationCheck) checkRefDimensions() int {
	reached := 0
	c.declaration.EachDimension(func(dimension string) bool {
		reached++
		c.outcome.DimensionsReached++
		c.outcome.DimensionReductionReached = false
		if model.ExpressionContainsNativeInvalidNumericLiteral(dimension) {
			c.invalid("ERA170", c.command()+" REF dimension has an invalid numeric expression")
			return false
		}
		if evaluator, ok := c.evaluator.(interface{ ConstructionFault(string) bool }); ok && evaluator.ConstructionFault(dimension) {
			c.constructionFault(dimension, "ERA170")
			return false
		}
		c.outcome.DimensionReductionReached = strings.TrimSpace(dimension) != ""
		if !c.outcome.DimensionReductionReached {
			if evaluator, ok := c.evaluator.(privateReducer); ok && evaluator.PrivateReductionActive() {
				c.outcome.Dimensions = append(c.outcome.Dimensions, 0)
			}
			return true
		}
		if c.outcome.DimensionReductionReached {
			if reduced, active, ok := c.privateReduction(dimension, true, "ERA170"); active {
				if !ok || !reduced.Known {
					if ok {
						c.valid = false
						c.outcome.AdmissionUnknown = true
					}
					if c.outcome.AdmissionUnknown {
						c.outcome.DimensionsPossible = c.declaration.DimensionCount
						c.evaluator.(privateReducer).WidenPrivateRemaining(c.declaration, reached, 0)
					}
					return false
				}
				if reduced.String || reduced.Value != 0 {
					c.invalid("ERA170", c.command()+" REF dimensions must be omitted or zero")
					return false
				}
				c.outcome.Dimensions = append(c.outcome.Dimensions, reduced.Value)
				return true
			}
		}
		if !c.checkArithmetic(dimension, "ERA170") {
			return false
		}
		if evaluator, ok := c.evaluator.(interface{ ReductionFault(string) bool }); ok && evaluator.ReductionFault(dimension) {
			c.valid = false
			return false
		}
		if value, known := c.integer(dimension); known && value != 0 {
			c.invalid("ERA170", c.command()+" REF dimensions must be omitted or zero")
			return false
		}
		return true
	})
	return reached
}

func (c *declarationCheck) checkDimensions() int {
	reached := 0
	c.declaration.EachDimension(func(source string) bool {
		reached++
		c.outcome.DimensionsReached++
		c.outcome.DimensionReductionReached = false
		if strings.TrimSpace(source) == "" {
			c.invalid("ERA151", c.command()+" dimension cannot be omitted")
			return false
		}
		if model.ExpressionContainsNativeInvalidNumericLiteral(source) {
			c.invalid("ERA151", c.command()+" dimension has an invalid numeric expression")
			return false
		}
		if model.ExpressionHasUnexpectedTrailingSource(source) {
			c.invalid("ERA151", c.command()+" constant expression has unexpected trailing source")
			return false
		}
		if evaluator, ok := c.evaluator.(interface{ ConstructionFault(string) bool }); ok && evaluator.ConstructionFault(source) {
			c.constructionFault(source, "ERA151")
			return false
		}
		if stringValue, known := c.stringType(source); known && stringValue {
			c.invalid("ERA151", c.command()+" dimension must be numeric")
			return false
		}
		c.outcome.DimensionReductionReached = true
		if reduced, active, ok := c.privateReduction(source, true, "ERA151"); active {
			if !ok || !reduced.Known {
				if ok {
					c.valid = false
					c.outcome.AdmissionUnknown = true
				}
				if c.outcome.AdmissionUnknown {
					c.outcome.DimensionsPossible = c.declaration.DimensionCount
					c.outcome.InitializersPossible = c.initializerValueCount()
					c.evaluator.(privateReducer).WidenPrivateRemaining(c.declaration, reached, 0)
				}
				return false
			}
			if reduced.String || reduced.Value < 1 {
				c.invalid("ERA151", c.command()+" dimension must be positive")
				return false
			}
			if reduced.Value > 1_000_000 {
				c.invalid("ERA170", c.command()+" dimension exceeds 1000000")
				return false
			}
			c.outcome.Dimensions = append(c.outcome.Dimensions, reduced.Value)
			return true
		}
		if !c.checkArithmetic(source, "ERA151") {
			return false
		}
		if evaluator, ok := c.evaluator.(interface{ ReductionFault(string) bool }); ok && evaluator.ReductionFault(source) {
			c.valid = false
			return false
		}
		dimension, known := c.integer(source)
		if !known {
			if evaluator, ok := c.evaluator.(interface{ KnownNonconstant(string) bool }); ok && evaluator.KnownNonconstant(source) {
				c.invalid("ERA151", c.command()+" dimension must be a compile-time term")
				return false
			}
			return true
		}
		if dimension < 1 {
			c.invalid("ERA151", "#DIM dimension must be positive")
			return false
		}
		if dimension > 1_000_000 {
			c.invalid("ERA170", c.command()+" dimension exceeds 1000000")
			return false
		}
		return true
	})
	return reached
}

func (c *declarationCheck) constructionFault(source, code string) {
	c.outcome.ConstructionFailed = true
	if evaluator, ok := c.evaluator.(interface {
		ConstructionFaultInfo(string) (bool, int, []int)
	}); ok {
		call, reached, checked := evaluator.ConstructionFaultInfo(source)
		c.outcome.ConstructionCallsReached = reached
		c.outcome.ConstructionCheckedCalls = checked
		if call {
			c.valid = false
			return
		}
	}
	c.invalid(code, c.command()+" expression cannot be constructed")
}

func (c *declarationCheck) checkTotalDimensions() {
	total, known, exceeds := 1, true, false
	if len(c.outcome.Dimensions) == c.declaration.DimensionCount && len(c.outcome.Dimensions) > 0 {
		for _, dimension := range c.outcome.Dimensions {
			if dimension < 1 {
				return
			}
			if total > 1_000_000/dimension {
				c.invalid("ERA170", c.command()+" total element count exceeds 1000000")
				return
			}
			total *= dimension
		}
		return
	}
	c.declaration.EachDimension(func(source string) bool {
		dimension, ok := c.integer(source)
		if !ok || dimension < 1 {
			known = false
			return false
		}
		if !exceeds {
			if total > 1_000_000/dimension {
				exceeds = true
			} else {
				total *= dimension
			}
		}
		return true
	})
	if known && exceeds {
		c.invalid("ERA170", c.command()+" total element count exceeds 1000000")
	}
}

func DeclarationDimensionsAdmitted(declaration model.DeclarationSyntax, private bool, evaluator model.DeclarationEvaluator) bool {
	if declaration.Command == "#LOCALSIZE" || declaration.Command == "#LOCALSSIZE" {
		return true
	}
	if declaration.Name == "" || !model.IsVariableIdentifier(declaration.Name) || private && !model.IsPrivateVariableIdentifier(declaration.Name) || declaration.UnexpectedSource {
		return false
	}
	if private {
		if reserved, ok := evaluator.(interface{ ReservedPrivateIdentifier(string) bool }); ok && reserved.ReservedPrivateIdentifier(declaration.Name) {
			return false
		}
	} else if reserved, ok := evaluator.(interface{ ReservedIdentifier(string) bool }); ok && reserved.ReservedIdentifier(declaration.Name) {
		return false
	}
	c := declarationCheck{declaration: declaration, private: private, valid: true}
	c.checkModifiers()
	c.checkConflicts()
	return c.valid
}
