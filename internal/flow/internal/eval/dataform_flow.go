package eval

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func SummaryDataFormIsSoleEntry(flow flowcall.SummaryControlFlow, source flowir.Source, at int) bool {
	return RequiredDataForm(len(flow.Nodes), at, func(index int) string {
		node := flow.Nodes[index]
		if node.Source < 0 || int(node.Source) >= source.LineCount() {
			return ""
		}
		return source.Line(int(node.Source)).Statement().Command
	})
}

func RequiredDataForm(count, at int, command func(int) string) bool {
	if at < 0 || at >= count || command(at) != "DATAFORM" {
		return false
	}
	start := DataFormBlockStart(at, command)
	if start < 0 {
		return false
	}
	choices, inList := 0, false
	for index := start + 1; index < count; index++ {
		switch cmd := command(index); cmd {
		case "DATALIST":
			if inList {
				return false
			}
			choices++
			inList = true
		case "ENDLIST":
			if !inList {
				return false
			}
			inList = false
		case "DATA", "DATAFORM":
			if !inList {
				choices++
			}
		case "ENDDATA":
			return index > at && !inList && choices == 1
		default:
			if runtimelex.PrintDataCommand(cmd) || cmd == "STRDATA" {
				return false
			}
		}
	}
	return false
}

func DataFormBlockStart(at int, command func(int) string) int {
	start := at - 1
	for ; start >= 0; start-- {
		cmd := command(start)
		if cmd == "ENDDATA" {
			return -1
		}
		if runtimelex.PrintDataCommand(cmd) || cmd == "STRDATA" {
			break
		}
	}
	return start
}
