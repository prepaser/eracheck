package analysis

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPrintValueRejectsInteriorAndLeadingOmittedArguments(t *testing.T) {
	for _, command := range []string{"PRINTV", "PRINTVL", "PRINTVK", "PRINTVD", "PRINTVN", "PRINTVKL", "PRINTSINGLEV", "PRINTSINGLEVK"} {
		for _, operands := range []string{",1", "1,,2", "1, ,2", ",", "1,,"} {
			t.Run(command+operands, func(t *testing.T) {
				result := analyzeOrdinaryCommandSource(t, "@MAIN\n"+command+" "+operands+"\nRETURN\n", model.Config{})
				if !hasOrdinaryCommandCandidate(result, 2, command+commandArgumentsCannotBeOmitted) {
					t.Fatalf("omitted argument was accepted: %#v", result.Candidates)
				}
			})
		}
	}
}

func TestPrintValueAcceptsTrailingCommaAndRawNonValueOutput(t *testing.T) {
	for _, source := range []string{
		"PRINTV",
		"PRINTV 1,",
		"PRINTVL 1,",
		`PRINTV "a,b",`,
		"PRINTSINGLEV 'a,1",
		"PRINTL 1,,2",
		"PRINTSINGLE 1,,2",
	} {
		result := analyzeOrdinaryCommandSource(t, "@MAIN\n"+source+"\nRETURN\n", model.Config{})
		for _, candidate := range result.Candidates {
			if candidate.At.Line == 2 && strings.Contains(candidate.Message, commandArgumentsCannotBeOmitted) {
				t.Fatalf("valid raw/trailing form was rejected %q: %#v", source, result.Candidates)
			}
		}
	}
}
