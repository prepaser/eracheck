package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The interpreter intentionally has no shared CFG code with the analyzer. It
// only models the small, generated language below and is a soundness oracle
// for ERA200 on its PRINTL statements.
type concreteCFGOp uint8

const (
	concretePrint concreteCFGOp = iota
	concreteIf
	concreteElse
	concreteEndIf
	concreteSIF
	concreteRepeat
	concreteRend
	concreteBreak
	concreteContinue
	concreteGoto
	concreteLabel
	concreteTryCall
	concreteCallForm
	concreteCatch
	concreteEndCatch
	concreteReturn
)

type concreteCFGInstruction struct {
	op      concreteCFGOp
	name    string
	value   int
	success bool
}

type concreteCFGProgram struct {
	name          string
	instructions  []concreteCFGInstruction
	options       model.Config
	definitions   []string
	wantReachable []string
}

const concreteAfterLoop = "after-loop"

func TestConcreteCFGOracleRejectsReachableERA200(t *testing.T) {
	for _, program := range generatedConcreteCFGPrograms() {
		t.Run(program.name, func(t *testing.T) { verifyConcreteCFGProgram(t, program) })
	}
}

func verifyConcreteCFGProgram(t *testing.T, program concreteCFGProgram) {
	t.Helper()
	source, printLines := program.Source()
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), source, 0o600)
	result, err := AnalyzeWithOptions(dir, program.options)
	if err != nil {
		t.Fatal(err)
	}
	reachable := program.ReachablePrints()
	if got := program.ReachablePrintNames(reachable); !slices.Equal(got, program.wantReachable) {
		t.Fatalf("concrete reachability = %v, want %v", got, program.wantReachable)
	}
	for _, diagnostic := range result.Diagnostics {
		index, print := printLines[diagnostic.Line]
		if diagnostic.Code == "ERA200" && print && reachable[index] {
			t.Fatalf("reachable PRINTL on line %d was diagnosed: %q\n%s",
				diagnostic.Line, diagnostic.Message, source)
		}
	}
}

func generatedConcreteCFGPrograms() []concreteCFGProgram {
	var programs []concreteCFGProgram
	for _, truth := range []int{0, 1} {
		programs = append(programs,
			concreteCFGProgram{
				name: "if-else-" + concreteName(truth),
				instructions: []concreteCFGInstruction{
					{op: concreteIf, value: truth},
					{op: concretePrint, name: "then"},
					{op: concreteElse},
					{op: concretePrint, name: "else"},
					{op: concreteEndIf},
					{op: concretePrint, name: "after"},
					{op: concreteReturn},
				},
				wantReachable: concreteIfReachable(truth),
			},
			concreteCFGProgram{
				name: "sif-" + concreteName(truth),
				instructions: []concreteCFGInstruction{
					{op: concreteSIF, value: truth},
					{op: concretePrint, name: "guarded"},
					{op: concretePrint, name: "after"},
					{op: concreteReturn},
				},
				wantReachable: concreteSIFReachable(truth),
			},
		)
	}
	for _, count := range []int{0, 1, 2} {
		programs = append(programs, concreteCFGProgram{
			name: "repeat-" + concreteName(count),
			instructions: []concreteCFGInstruction{
				{op: concreteRepeat, value: count},
				{op: concretePrint, name: "body"},
				{op: concreteRend},
				{op: concretePrint, name: "after"},
				{op: concreteReturn},
			},
			wantReachable: concreteRepeatReachable(count),
		})
	}
	programs = append(programs,
		concreteCFGProgram{
			name: "repeat-break",
			instructions: []concreteCFGInstruction{
				{op: concreteRepeat, value: 2},
				{op: concretePrint, name: "before-break"},
				{op: concreteBreak},
				{op: concretePrint, name: "after-break"},
				{op: concreteRend},
				{op: concretePrint, name: concreteAfterLoop},
				{op: concreteReturn},
			},
			wantReachable: []string{"before-break", concreteAfterLoop},
		},
		concreteCFGProgram{
			name: "repeat-continue",
			instructions: []concreteCFGInstruction{
				{op: concreteRepeat, value: 2},
				{op: concretePrint, name: "before-continue"},
				{op: concreteContinue},
				{op: concretePrint, name: "after-continue"},
				{op: concreteRend},
				{op: concretePrint, name: concreteAfterLoop},
				{op: concreteReturn},
			},
			wantReachable: []string{"before-continue", concreteAfterLoop},
		},
		concreteCFGProgram{
			name: "label-goto",
			instructions: []concreteCFGInstruction{
				{op: concreteGoto, name: "DONE"},
				{op: concretePrint, name: "skipped"},
				{op: concreteLabel, name: "DONE"},
				{op: concretePrint, name: "target"},
				{op: concreteReturn},
			},
			wantReachable: []string{"target"},
		},
		concreteCFGProgram{
			name: "dynamic-form-fallthrough",
			instructions: []concreteCFGInstruction{
				{op: concreteCallForm, name: "PRESENT_{1}"},
				{op: concretePrint, name: "after-form"},
				{op: concreteReturn},
			},
			definitions:   []string{"@PRESENT_1", "RETURN"},
			wantReachable: []string{"after-form"},
		},
		concreteCFGProgram{
			name: "try-call-success",
			instructions: []concreteCFGInstruction{
				{op: concreteTryCall, name: "PRESENT", success: true},
				{op: concretePrint, name: "success"},
				{op: concreteCatch},
				{op: concretePrint, name: "failure"},
				{op: concreteEndCatch},
				{op: concretePrint, name: "after"},
				{op: concreteReturn},
			},
			definitions:   []string{"@PRESENT", "RETURN"},
			wantReachable: []string{"success", "after"},
		},
		concreteCFGProgram{
			name:    "try-call-failure",
			options: model.Config{World: "closed"},
			instructions: []concreteCFGInstruction{
				{op: concreteTryCall, name: "MISSING"},
				{op: concretePrint, name: "success"},
				{op: concreteCatch},
				{op: concretePrint, name: "failure"},
				{op: concreteEndCatch},
				{op: concretePrint, name: "after"},
				{op: concreteReturn},
			},
			wantReachable: []string{"failure", "after"},
		},
	)
	return programs
}

func concreteIfReachable(truth int) []string {
	if truth == 0 {
		return []string{"else", "after"}
	}
	return []string{"then", "after"}
}

func concreteSIFReachable(truth int) []string {
	if truth == 0 {
		return []string{"after"}
	}
	return []string{"guarded", "after"}
}

func concreteRepeatReachable(count int) []string {
	if count == 0 {
		return []string{"after"}
	}
	return []string{"body", "after"}
}

func concreteName(value int) string {
	switch value {
	case 0:
		return "zero"
	case 1:
		return "one"
	case 2:
		return "two"
	}
	return strconv.Itoa(value)
}

func (p concreteCFGProgram) Source() ([]byte, map[int]int) {
	var source strings.Builder
	source.WriteString("@MAIN\n")
	printLines := make(map[int]int)
	for index, instruction := range p.instructions {
		line := index + 2
		source.WriteString(instruction.Source())
		source.WriteByte('\n')
		if instruction.op == concretePrint {
			printLines[line] = index
		}
	}
	for _, line := range p.definitions {
		source.WriteString(line)
		source.WriteByte('\n')
	}
	return []byte(source.String()), printLines
}

func (instruction concreteCFGInstruction) Source() string {
	switch instruction.op {
	case concretePrint:
		return "PRINTL " + instruction.name
	case concreteIf:
		return "IF " + strconv.Itoa(instruction.value)
	case concreteElse:
		return "ELSE"
	case concreteEndIf:
		return "ENDIF"
	case concreteSIF:
		return "SIF " + strconv.Itoa(instruction.value)
	case concreteRepeat:
		return "REPEAT " + strconv.Itoa(instruction.value)
	case concreteRend:
		return "REND"
	case concreteBreak:
		return "BREAK"
	case concreteContinue:
		return "CONTINUE"
	case concreteGoto:
		return "GOTO " + instruction.name
	case concreteLabel:
		return "$" + instruction.name
	case concreteTryCall:
		return "TRYCCALL " + instruction.name
	case concreteCallForm:
		return "CALLFORM " + instruction.name
	case concreteCatch:
		return "CATCH"
	case concreteEndCatch:
		return "ENDCATCH"
	case concreteReturn:
		return "RETURN"
	default:
		panic("unknown concrete CFG instruction")
	}
}

func (p concreteCFGProgram) ReachablePrints() map[int]bool {
	ifEnd, elseEnd := concreteIfTargets(p.instructions)
	tryCatch, catchEnd := concreteTryTargets(p.instructions)
	execution := concreteExecution{
		instructions: p.instructions,
		ifEnd:        ifEnd, elseEnd: elseEnd, repeatEnd: concreteRepeatEnds(p.instructions),
		tryCatch: tryCatch, catchEnd: catchEnd,
		labels: map[string]int{}, reached: map[int]bool{},
	}
	for index, instruction := range p.instructions {
		if instruction.op == concreteLabel {
			execution.labels[instruction.name] = index
		}
	}
	for steps := 0; execution.Running(); steps++ {
		if steps > 128 {
			panic("concrete CFG program did not terminate")
		}
		execution.Step()
	}
	return execution.reached
}

type concreteExecution struct {
	instructions              []concreteCFGInstruction
	ifEnd, elseEnd, repeatEnd map[int]int
	tryCatch, catchEnd        map[int]int
	labels                    map[string]int
	reached                   map[int]bool
	loops                     []concreteLoop
	pc                        int
	done                      bool
}

func (e *concreteExecution) Running() bool {
	return !e.done && e.pc >= 0 && e.pc < len(e.instructions)
}

func (e *concreteExecution) Step() {
	instruction := e.instructions[e.pc]
	switch instruction.op {
	case concretePrint:
		e.reached[e.pc] = true
		e.pc++
	case concreteIf:
		e.StepIf(instruction.value)
	case concreteElse:
		e.pc = e.ifEnd[e.pc] + 1
	case concreteEndIf, concreteLabel, concreteCallForm:
		e.pc++
	case concreteSIF:
		if instruction.value == 0 {
			e.pc += 2
		} else {
			e.pc++
		}
	case concreteRepeat:
		e.StepRepeat(instruction.value)
	case concreteRend:
		e.StepRend()
	case concreteBreak:
		loop := e.loops[len(e.loops)-1]
		e.loops = e.loops[:len(e.loops)-1]
		e.pc = loop.end + 1
	case concreteContinue:
		e.pc = e.loops[len(e.loops)-1].end
	case concreteGoto:
		e.pc = e.labels[instruction.name]
	case concreteTryCall:
		if instruction.success {
			e.pc++
		} else {
			e.pc = e.tryCatch[e.pc] + 1
		}
	case concreteCatch:
		e.pc = e.catchEnd[e.pc] + 1
	case concreteEndCatch:
		e.pc++
	case concreteReturn:
		e.done = true
	}
}

func (e *concreteExecution) StepIf(value int) {
	if value != 0 {
		e.pc++
	} else if elseIndex, ok := e.elseEnd[e.pc]; ok {
		e.pc = elseIndex + 1
	} else {
		e.pc = e.ifEnd[e.pc] + 1
	}
}

func (e *concreteExecution) StepRepeat(count int) {
	if count <= 0 {
		e.pc = e.repeatEnd[e.pc] + 1
		return
	}
	e.loops = append(e.loops, concreteLoop{start: e.pc + 1, end: e.repeatEnd[e.pc], remaining: count})
	e.pc++
}

func (e *concreteExecution) StepRend() {
	loop := &e.loops[len(e.loops)-1]
	loop.remaining--
	if loop.remaining > 0 {
		e.pc = loop.start
		return
	}
	e.loops = e.loops[:len(e.loops)-1]
	e.pc++
}

func (p concreteCFGProgram) ReachablePrintNames(reachable map[int]bool) []string {
	names := make([]string, 0, len(reachable))
	for index, instruction := range p.instructions {
		if instruction.op == concretePrint && reachable[index] {
			names = append(names, instruction.name)
		}
	}
	return names
}

type concreteLoop struct {
	start, end, remaining int
}

func concreteIfTargets(instructions []concreteCFGInstruction) (map[int]int, map[int]int) {
	ends, elses := make(map[int]int), make(map[int]int)
	stack := make([]int, 0, 2)
	for index, instruction := range instructions {
		switch instruction.op {
		case concreteIf:
			stack = append(stack, index)
		case concreteElse:
			elses[stack[len(stack)-1]] = index
		case concreteEndIf:
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			ends[start], ends[index] = index, index
			if elseIndex, ok := elses[start]; ok {
				ends[elseIndex] = index
			}
		}
	}
	return ends, elses
}

func concreteRepeatEnds(instructions []concreteCFGInstruction) map[int]int {
	ends := make(map[int]int)
	stack := make([]int, 0, 2)
	for index, instruction := range instructions {
		switch instruction.op {
		case concreteRepeat:
			stack = append(stack, index)
		case concreteRend:
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			ends[start] = index
		}
	}
	return ends
}

func concreteTryTargets(instructions []concreteCFGInstruction) (map[int]int, map[int]int) {
	catches, ends := make(map[int]int), make(map[int]int)
	stack := make([]int, 0, 1)
	for index, instruction := range instructions {
		switch instruction.op {
		case concreteTryCall:
			stack = append(stack, index)
		case concreteCatch:
			start := stack[len(stack)-1]
			catches[start] = index
		case concreteEndCatch:
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			ends[start], ends[index] = index, index
			ends[catches[start]] = index
		}
	}
	return catches, ends
}
