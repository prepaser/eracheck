package main

import (
	"fmt"
	"go/format"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// Each family describes the execution semantics shared by its spellings.
// Value-dependent orders have a dedicated interpreter in each trust domain.
type operationOrder struct {
	order      string
	operations []string
}

var orders = []operationOrder{
	{"Source", []string{"Builtin", "Numeric", "Character", "DataTable", "Map", "XML", "Graphics", "NamedVariable", "Condition", "Select", "Case", "Assert", "SkipDisplay", "While", "Loop", "Return", "Terminate", "PrintSpecial"}},
	{"None", []string{"Raw", "RawLine", "Block", "Break", "Continue", "CaseElse", "EndSelect", "Next", "PrintPlain", "PrintLayout", "PrintInventory"}},
	{"Guarded", []string{"Guarded", "StringEqualPrefix", "Input", "AddSpecialCharacter", "PrintImage", "ArraySort", "ArrayShift", "SortCharacter", "Conservative"}},
	{"Format", []string{"Format", "PrintForm", "ReturnForm", "ReuseLine"}},
	{"Output", []string{"PrintValue", "PrintString", "PrintForms", "PrintData"}},
	{"Call", []string{"Call", "TryCall", "FormCall", "Jump", "FormJump", "TryList", "Goto"}},
	{"First", []string{"Times"}},
	{"TargetLast", []string{"Power"}},
	{"Swap", []string{"Swap"}},
	{"Range", []string{"VarSet", "CVarSet"}},
	{"BitUpdates", []string{"Bits"}},
	{"ColumnFirst", []string{"DataTableOptions"}},
	{"Reference", []string{"ArrayCopy", "ArrayRemove", "Split", "HTMLSplit", "Metadata"}},
	{"LoopEntry", []string{"For", "Repeat"}},
}

func validateExecution(c normalizedContract) {
	if c.RawForm && !c.RawText {
		panic("raw form missing raw text: " + c.Name)
	}
	switch c.InputKind {
	case "":
		if c.Operation == "Input" {
			panic("missing input kind: " + c.Name)
		}
	case "Number", "String", "TimedNumber", "TimedString":
		if c.Operation != "Input" {
			panic("input kind on non-input: " + c.Name)
		}
	default:
		panic("unknown input kind: " + c.Name)
	}
	switch c.Numeric {
	case "", "Expression", "Actuals", "ForStart", "BitArguments", "PowerArguments", "PrintValues", "PrintFormat":
	default:
		panic("unknown numeric schedule: " + c.Name)
	}
	expectedNumeric := map[string]string{
		"Condition": "Expression", "While": "Expression", "Select": "Expression", "Assert": "Expression", "Repeat": "Expression", "Loop": "Expression",
		"Call": "Actuals", "TryCall": "Actuals", "For": "ForStart", "Bits": "BitArguments", "Power": "PowerArguments",
		"PrintValue": "PrintValues", "PrintForm": "PrintFormat",
	}
	expected := expectedNumeric[c.Operation]
	if c.Name == "RETURN" {
		expected = "PrintValues"
	} else if c.Name == "RETURNF" {
		expected = "Expression"
	}
	if c.Numeric != expected {
		panic("numeric schedule conflicts with operation: " + c.Name)
	}
	switch c.CallKind {
	case "":
		if c.OptionalCall || c.ConditionalCall || c.TargetExpression || c.TailCall {
			panic("call flags on non-call: " + c.Name)
		}
	case "Static", "Form", "Goto", "FormGoto", "List":
		if c.Kind == "method" {
			panic("command call on method: " + c.Name)
		}
	default:
		panic("unknown call kind: " + c.Name)
	}
	switch c.Operation {
	case "Call", "TryCall", "Jump":
		if c.CallKind != "Static" {
			panic("call kind conflicts with operation: " + c.Name)
		}
	case "FormCall", "FormJump":
		if c.CallKind != "Form" {
			panic("call kind conflicts with operation: " + c.Name)
		}
	case "Goto":
		if c.CallKind != "Goto" && c.CallKind != "FormGoto" {
			panic("call kind conflicts with operation: " + c.Name)
		}
	case "TryList":
		if c.CallKind != "List" {
			panic("call kind conflicts with operation: " + c.Name)
		}
	default:
		if c.CallKind != "" {
			panic("call kind conflicts with operation: " + c.Name)
		}
	}

	if c.ConditionalCall && !c.OptionalCall || c.TargetExpression && c.TailCall ||
		(c.TargetExpression || c.TailCall) && c.CallKind != "Static" && c.CallKind != "Form" ||
		c.OptionalCall && c.CallKind == "List" {
		panic("invalid call flags: " + c.Name)
	}
	condition := c.Operation == "Condition" || c.Operation == "Select" || c.Operation == "While" || c.Operation == "Repeat" || c.Operation == "Loop"
	if c.Condition != condition {
		panic("invalid condition operation: " + c.Name)
	}
	if c.Operation == "Call" && c.OptionalCall || c.Operation == "TryCall" && !c.OptionalCall ||
		(c.Operation == "Jump" || c.Operation == "FormJump") != c.TailCall {
		panic("call flags conflict with operation: " + c.Name)
	}
	if c.Kind == "method" && (c.Partial || c.ForceConstruction || c.ReduceConstruction) {
		panic("command flags on method: " + c.Name)
	}

	if c.MethodOrderEM && len(c.MethodOrder) == 0 || len(c.TwoArgOrder) > 0 && (len(c.TwoArgOrder) != 2 || len(c.MethodOrder) == 0) {
		panic("missing method argument order: " + c.Name)
	}
	for _, slots := range [][]int{c.MethodOrder, c.TwoArgOrder} {
		if len(slots) == 0 {
			continue
		}
		if c.Kind == "command" {
			panic("method order on command: " + c.Name)
		}
		used := make([]bool, len(slots))
		for _, slot := range slots {
			if slot < 0 || slot >= len(slots) || used[slot] {
				panic("invalid method argument order: " + c.Name)
			}
			used[slot] = true
		}
	}
	if len(c.MethodOrder) != 0 {
		maximum := 0
		acceptsPair := false
		for _, overload := range c.Overloads {
			if overload.Kind != "method" {
				continue
			}
			if overload.Max < 0 {
				panic("unbounded method argument order: " + c.Name)
			}
			maximum = max(maximum, overload.Max)
			acceptsPair = acceptsPair || overload.Min <= 2 && overload.Max >= 2
		}
		if len(c.MethodOrder) != maximum || len(c.TwoArgOrder) != 0 && !acceptsPair {
			panic("method order disagrees with arity: " + c.Name)
		}
	}
	if c.ResourceAccess != "" {
		switch c.ResourceAccess {
		case "Graphics", "XML", "DataTable":
			if c.Operation != c.ResourceAccess {
				panic("resource access conflicts with operation: " + c.Name)
			}
		default:
			panic("unknown resource access: " + c.Name)
		}
	}
	if (c.Wait || c.Newline) && !strings.HasPrefix(c.Operation, "Print") {
		panic("non-output display flags: " + c.Name)
	}
	if (c.Operation == "Conservative") != (c.Disposition != "modeled") {
		panic("inconsistent execution disposition: " + c.Name)
	}
	for _, group := range orders {
		for _, op := range group.operations {
			if c.Operation != op {
				continue
			}
			if (strings.HasPrefix(op, "Print") || group.order == "Call" || group.order == "BitUpdates") && c.Kind == "method" {
				panic("command operation on method: " + c.Name)
			}
			if group.order == "BitUpdates" || group.order == "TargetLast" || group.order == "Range" {
				if len(c.MutationTargets) == 0 || c.MutationTargets[0] != 0 {
					panic("missing execution destination: " + c.Name)
				}
			}
			return
		}
	}
	panic("unknown execution operation: " + c.Name)
}

func writeGraphicsGuards(out *strings.Builder, entries []normalizedContract) {
	out.WriteString(`
type GraphicsGuard struct {
	Index int
	Min, Max int64
	Nonzero bool
}
`)
	var lookup, names strings.Builder
	for _, entry := range entries {
		if len(entry.GraphicsGuards) == 0 {
			continue
		}
		if entry.Operation != "Graphics" || entry.ArgumentPolicy != "eager-prefix" {
			panic("invalid graphics guard: " + entry.Name)
		}
		fmt.Fprintf(&names, "case %q: return true\n", entry.Name)
		fmt.Fprintf(&lookup, "case %q:\n", entry.Name)
		var supported []string
		maxArgs := 0
		for _, o := range entry.Overloads {
			if o.Kind != "method" {
				continue
			}
			profiles := entry.Runtime
			if o.Runtime != nil {
				profiles = *o.Runtime
			}
			if o.Max < o.Min || profiles.EmueraEM != "method" {
				panic("invalid graphics overload: " + entry.Name)
			}
			maxArgs = max(maxArgs, o.Max)
			test := fmt.Sprintf("count >= %d && count <= %d", o.Min, o.Max)
			if o.Min == o.Max {
				test = fmt.Sprintf("count == %d", o.Min)
			}
			if profiles.Emuera1824 == "-" {
				test += " && em"
			}
			supported = append(supported, test)
		}
		if entry.BufferFrom < 0 || entry.BufferFrom >= maxArgs {
			panic("invalid graphics buffer gate: " + entry.Name)
		}
		fmt.Fprintf(&lookup, "if %s {return guards%s[:],%d}\n", strings.Join(supported, " || "), entry.Name, entry.BufferFrom)
		fmt.Fprintf(out, "var guards%s=[...]GraphicsGuard{\n", entry.Name)
		last := -1
		for _, g := range entry.GraphicsGuards {
			if g.Index <= last || g.Index >= maxArgs || g.Min > g.Max {
				panic("invalid graphics argument range: " + entry.Name)
			}
			fmt.Fprintf(out, "{Index:%d,Min:%d,Max:%d,Nonzero:%t},\n", g.Index, g.Min, g.Max, g.Nonzero)
			last = g.Index
		}
		fmt.Fprintln(out, "}")
	}
	fmt.Fprintf(out, "func HasGraphicsGuards(name string) bool {switch name { %s }; return false }\n", names.String())
	fmt.Fprintf(out, "// GraphicsGuards returns read-only operand checks in evaluation order.\nfunc GraphicsGuards(name string,count int,em bool)([]GraphicsGuard,int){switch name { %s };return nil,0}\n", lookup.String())
}

func executionBytes(entries []normalizedContract) []byte {
	var out strings.Builder
	out.WriteString(generatedHeader + "\n\npackage contracts\n\n")
	fmt.Fprintln(&out, "func BuiltinActivationGuarded(name string) bool { switch name {")
	for _, c := range entries {
		if c.ActivationGuarded {
			if c.ArgumentPolicy != "eager-prefix" {
				panic("activation guard requires eager-prefix policy: " + c.Name)
			}
			fmt.Fprintf(&out, "case %q: return true\n", c.Name)
		}
	}
	fmt.Fprintln(&out, "}; return false }")
	writeGraphicsGuards(&out, entries)
	out.WriteString("type Operation uint8\nconst (\nOpUnknown Operation = iota\n")
	names := make(map[string]string)
	for _, group := range orders {
		for _, op := range group.operations {
			if names[op] != "" {
				panic("duplicate execution operation: " + op)
			}
			names[op] = group.order
			fmt.Fprintln(&out, "Op"+op)
		}
	}
	out.WriteString(")\ntype OperandOrder uint8\nconst (\nOrderUnknown OperandOrder = iota\n")
	for _, group := range orders {
		fmt.Fprintln(&out, "Order"+group.order)
	}
	out.WriteString(`)
type ResourceAccess uint8
const (
    AccessNone ResourceAccess = iota
    AccessGraphics
    AccessXML
    AccessDataTable
)

type CallKind uint8
const (
    CallNone CallKind = iota
    CallStatic
    CallForm
    CallGoto
    CallFormGoto
    CallList
)

type InputKind uint8
const (
    InputNone InputKind = iota
    InputNumber
    InputString
    InputTimedNumber
    InputTimedString
)

type NumericOperands uint8
const (
    NumericNone NumericOperands = iota
    NumericExpression
    NumericActuals
    NumericForStart
    NumericBitArguments
    NumericPowerArguments
    NumericPrintValues
    NumericPrintFormat
)

type Execution struct {
    ResourceAccess ResourceAccess
    Numeric NumericOperands
    Input InputKind
    Call CallKind
    OptionalCall bool
    ConditionalCall bool
    TargetExpression bool
    TailCall bool
    Condition bool
    Partial bool
    ForceConstruction bool
    ReduceConstruction bool
    RawText bool
    RawForm bool
    SummaryStructural bool
    Operation Operation
    Order OperandOrder
    DebugOnly bool
    Wait bool
    Newline bool
    DisplayGuard bool
}

type ExecutionID uint8

func ExecutionFor(command string) Execution { return ExecutionIDFor(command).Descriptor() }
func (id ExecutionID) Descriptor() Execution { return executions[id] }

func ExecutionIDFor(command string) ExecutionID {
    switch command {
`)
	var descriptors strings.Builder
	descriptors.WriteString("var executions = [...]Execution{ {},\n")
	id := 0
	for _, group := range orders {
		for _, op := range group.operations {
			type flags struct {
				debug, wait, newline, display                                   bool
				optional, conditional, targetExpression, tail                   bool
				condition, partial, force, reduce, rawText, rawForm, structural bool
				access, call, numeric, input                                    string
			}
			var variants []flags
			keys := make(map[flags][]string)
			for _, entry := range entries {
				if entry.Operation != op {
					continue
				}
				f := flags{entry.ArgumentPolicy == "debug-only", entry.Wait, entry.Newline, entry.DisplayGuard,
					entry.OptionalCall, entry.ConditionalCall, entry.TargetExpression, entry.TailCall,
					entry.Condition, entry.Partial, entry.ForceConstruction, entry.ReduceConstruction, entry.RawText, entry.RawForm, entry.SummaryStructural,
					entry.ResourceAccess, entry.CallKind, entry.Numeric, entry.InputKind}
				if f.input == "" {
					f.input = "None"
				}
				if f.numeric == "" {
					f.numeric = "None"
				}
				if f.call == "" {
					f.call = "None"
				}
				if f.access == "" {
					f.access = "None"
				}
				if keys[f] == nil {
					variants = append(variants, f)
				}
				keys[f] = append(keys[f], fmt.Sprintf("%q", entry.Name))
			}
			for _, f := range variants {
				id++
				fmt.Fprintf(&out, "case %s:\nreturn %d\n", strings.Join(keys[f], ","), id)
				fmt.Fprintf(&descriptors, "{Access%s,Numeric%s,Input%s,Call%s,%t,%t,%t,%t,%t,%t,%t,%t,%t,%t,%t,Op%s,Order%s,%t,%t,%t,%t},\n", f.access, f.numeric, f.input, f.call, f.optional, f.conditional, f.targetExpression, f.tail, f.condition, f.partial, f.force, f.reduce, f.rawText, f.rawForm, f.structural, op, group.order, f.debug, f.wait, f.newline, f.display)
			}
		}
	}
	out.WriteString("}\nreturn 0\n}\n")
	out.WriteString(descriptors.String())
	out.WriteString("}\n")
	out.WriteString(`
// LoadTimeConstruction reports whether this command is constructed before execution.
func (e Execution) LoadTimeConstruction(reduce bool) bool {
    return e.ForceConstruction || reduce && e.ReduceConstruction
}
`)
	writeBinaryPlan(&out)
	writeOperandSteps(&out)
	writeGuardedSteps(&out)
	writeMethodOrder(&out, entries)
	result, err := format.Source([]byte(out.String()))
	check(err)
	return result
}

func writeBinaryPlan(out *strings.Builder) {
	fmt.Fprintf(out, "const StringRepeatLimit = %d\n", value.StringRepeatLimit)
	out.WriteString(`
const FoldedStringLimit = 1 << 20

// BinaryType requires two known operand types. The result is (string, valid).
func BinaryType(op string, leftString, rightString bool) (bool, bool) {
	switch op {
	case "+":
		return leftString && rightString, leftString == rightString
	case "*":
		return leftString != rightString, !leftString || !rightString
	case "==", "!=", "<", "<=", ">", ">=":
		return false, leftString == rightString
	case "-", "/", "%", "<<", ">>", "&", "|", "^", "&&", "||", "^^", "!&", "!|":
		return false, !leftString && !rightString
	}
	return false, false
}

type AssignmentPlan struct {
	Binary string
	Valid bool
	stringOnly bool
}

func AssignmentFor(op string) AssignmentPlan {
	switch op {
	case "=":
		return AssignmentPlan{Valid:true}
	case "'=":
		return AssignmentPlan{Valid:true, stringOnly:true}
	case "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=":
		return AssignmentPlan{Valid:true, Binary:op[:len(op)-1]}
	}
	return AssignmentPlan{}
}

// RequiresString returns the required RHS type and whether the target accepts the operator.
func (p AssignmentPlan) RequiresString(targetString bool) (bool, bool) {
	if p.Binary == "" {
		return targetString, p.Valid && (!p.stringOnly || targetString)
	}
	result, valid := BinaryType(p.Binary, targetString, false)
	if valid && result == targetString {
		return false, true
	}
	result, valid = BinaryType(p.Binary, targetString, true)
	return true, valid && result == targetString
}

func (p AssignmentPlan) Accepts(targetString, rhsString bool) bool {
	want, valid := p.RequiresString(targetString)
	return valid && rhsString == want
}

type BinaryPlan struct {
	DivisorFirst bool
	Lazy bool
	SkipOnTrue bool
	shortValue int
}

func BinaryFor(operator string) BinaryPlan {
	switch operator {
	case "/", "%":
		return BinaryPlan{DivisorFirst:true}
	case "&&":
		return BinaryPlan{Lazy:true}
	case "!&":
		return BinaryPlan{Lazy:true,shortValue:1}
	case "||":
		return BinaryPlan{Lazy:true,SkipOnTrue:true,shortValue:1}
	case "!|":
		return BinaryPlan{Lazy:true,SkipOnTrue:true}
	}
	return BinaryPlan{}
}

func (p BinaryPlan) ShortCircuit(canFalse, canTrue bool) (int,bool) {
	if !p.Lazy || canFalse == canTrue || p.SkipOnTrue != canTrue { return 0,false }
	return p.shortValue,true
}

func (p BinaryPlan) RequiresRight(canFalse,canTrue bool) bool {
	return !p.Lazy || canFalse != canTrue && p.SkipOnTrue != canTrue
}

func ShortCircuit(operator string, left int, known bool) (int,bool) {
	return BinaryFor(operator).ShortCircuit(known && left == 0,known && left != 0)
}
`)
}

func writeOperandSteps(out *strings.Builder) {
	out.WriteString(`
type OperandRole uint8
const (
    OperandValue OperandRole = iota
    OperandReference
    OperandRead
    OperandWrite
    OperandIdentifier
    OperandMetadata
)

type OperandStep struct {
    Index int
    Role OperandRole
}

func DataTableOptionRole(index int) OperandRole {
	if index >= 2 && index%2==0 {return OperandMetadata}
	return OperandValue
}

// OperandSteps describes the fixed evaluation order. The caller applies any
// runtime availability and value-dependent guards before executing these steps.
func OperandSteps(operation Operation, count int, modern bool) ([]OperandStep, bool) {
    if count < 0 { return nil, false }
    var result []OperandStep
    add := func(index int, role OperandRole) { if index < count {
        if result==nil {
            size:=count
            if operation==OpBits {size=3*(count-1)}
            result=make([]OperandStep,0,size)
        }
        result = append(result, OperandStep{index, role})
    } }
    source := func() { for index := 0; index < count; index++ { add(index, OperandValue) } }
    switch operation {
    case OpTimes:
        add(0, OperandValue)
    case OpPower:
        if count < 3 { source(); break }
        add(1, OperandValue); add(2, OperandValue); add(0, OperandReference)
    case OpSwap:
        add(0, OperandValue); add(1, OperandValue)
    case OpVarSet:
        if count < 3 { add(0, OperandReference); add(1, OperandValue); break }
        add(0, OperandReference)
        if count >= 4 { add(3, OperandValue) }
        add(2, OperandValue); add(1, OperandValue)
    case OpCVarSet:
        if count < 4 { add(0, OperandReference); add(1, OperandValue); add(2, OperandValue); break }
        add(0, OperandReference); add(1, OperandValue); add(3, OperandValue)
        if count >= 5 { add(4, OperandValue) }
        add(2, OperandValue)
    case OpDataTableOptions:
        if !modern || count < 2 { source(); break }
        add(1, OperandValue); add(0, OperandValue)
        for index := 2; index < count; index++ {
            add(index, DataTableOptionRole(index))
        }
    case OpBits:
        for index := 1; index < count; index++ {
            add(index, OperandValue); add(0, OperandRead); add(0, OperandWrite)
        }
    case OpSplit, OpHTMLSplit:
        reference := 2
        if operation == OpHTMLSplit { reference = 1 }
        for index := 0; index < count; index++ {
            role := OperandValue
            if index == reference { role = OperandIdentifier }
            add(index, role)
        }
    default: return nil,false
    }
    return result, true
}
`)
}

func writeGuardedSteps(out *strings.Builder) {
	out.WriteString(`
// GuardedOperandSteps describes the maximum order of guarded operations.
func GuardedOperandSteps(operation Operation, count int) ([]OperandStep, bool) {
    if count < 0 { return nil, false }
    var order []int
    switch operation {
    case OpArrayShift:
        order = []int{0, 1, 3, 4, 2}
    case OpArraySort:
        order = []int{0, 1, 2, 3}
    case OpFor:
        if count < 3 { order = []int{0, 1} } else { order = []int{1, 0, 2, 3} }
    default:
        return nil, false
    }
    var steps []OperandStep
    for _, index := range order {
        if index < count {
            role := OperandValue
            if index == 0 { role = OperandReference }
            if operation == OpFor && count < 3 { role = OperandValue }
            if operation == OpArraySort && index == 1 { role = OperandMetadata }
            steps = append(steps, OperandStep{index, role})
        }
    }
    if operation == OpFor {
        for index := 4; index < count; index++ { steps = append(steps, OperandStep{index, OperandValue}) }
    }
    return steps, true
}

// TimedInputIndexes gives the native operand order for timed inputs.
func TimedInputIndexes(kind InputKind, count int, modern bool) ([5]int, int) {
    var indexes [5]int
    if kind != InputTimedNumber && kind != InputTimedString { return indexes, 0 }
    order := [...]int{0, 1, 4, 2, 3}
    if !modern { order = [...]int{0, 1, 2, 3, -1} }
    n := 0
    for _, index := range order {
        if index >= 0 && index < count { indexes[n] = index; n++ }
    }
    return indexes, n
}

// TimerStarts reports whether the concrete duration starts a timer.
func TimerStarts(command string, duration int) bool {
    return duration > 0 && (command != "INPUTMOUSEKEY" || int32(duration) > 0)
}

// UpdateBit applies one bit update after the argument has been evaluated.
func UpdateBit(command string, current, bit int) (int, bool) {
    if bit < 0 || bit >= 64 { return 0, false }
    mask := uint64(1) << uint(bit)
    value := uint64(current)
    switch command {
    case "SETBIT": value |= mask
    case "CLEARBIT": value &^= mask
    case "INVERTBIT": value ^= mask
    default: return 0, false
    }
    return int(int64(value)), true
}

type OperandDecision uint8
const (
    OperandContinue OperandDecision = iota
    OperandStop
    OperandReject
)

// GuardedOperandDecision applies the native argument gate after its evaluation.
func GuardedOperandDecision(operation Operation, index int, value int32) OperandDecision {
    switch operation {
    case OpArrayShift:
        if index == 1 && value == 0 { return OperandStop }
        if index == 3 && value < 0 { return OperandReject }
        if index == 4 {
            if value < 0 { return OperandReject }
            if value == 0 { return OperandStop }
        }
    case OpArraySort:
        if index == 2 && value < 0 { return OperandReject }
        if index == 3 {
            if value < 0 { return OperandReject }
            if value == 0 { return OperandStop }
        }
    }
    return OperandContinue
}
`)
}

func writeMethodOrder(out *strings.Builder, entries []normalizedContract) {
	out.WriteString(`
// MethodArgumentOrder returns a detached nonstandard order. Missing optional
// slots are excluded. Type, availability and lazy evaluation checks still apply.
func MethodArgumentOrder(name string, count int, modern bool) []int {
    var order []int
    switch name {
`)
	for _, entry := range entries {
		if len(entry.MethodOrder) == 0 {
			continue
		}
		fmt.Fprintf(out, "case %q:\n", entry.Name)
		if entry.MethodOrderEM {
			out.WriteString("if !modern { return nil }\n")
		}
		if len(entry.TwoArgOrder) != 0 {
			fmt.Fprintf(out, "if count == 2 { return %#v }\n", entry.TwoArgOrder)
		}
		fmt.Fprintf(out, "order = %#v\n", entry.MethodOrder)
	}
	out.WriteString(`default: return nil
    }
    actual := order[:0]
    for _, index := range order {
        if index < count {actual=append(actual,index)}
    }
    return actual
}
`)
}
