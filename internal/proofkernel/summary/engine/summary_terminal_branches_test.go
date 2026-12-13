package engine

import (
	"strings"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSummaryTerminalBranches(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       []string
	}{
		{"two failures", "USER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF\nRETURN", []string{"zero", "zero"}},
		{"one failure", "USER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nENDIF\nRETURN", nil},
		{"distinct failures", "USER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nELSE\nUSER_R=(-9223372036854775807-1)/-1\nENDIF\nRETURN", []string{"zero", "overflow"}},
		{"known branch", "USER_N=0\nIF 1\nUSER_R=1/USER_N\nELSE\nRETURN\nENDIF\nRETURN", []string{"zero"}},
		{"known variable false", "USER_N=0\nIF USER_N\nRETURN\nELSE\nUSER_R=1/USER_N\nENDIF\nRETURN", []string{"zero"}},
		{"known variable true", "USER_N=1\nIF USER_N\nUSER_R=1/(USER_N-1)\nELSE\nRETURN\nENDIF\nRETURN", []string{"zero"}},
		{"known variable returns", "USER_N=1\nIF USER_N\nRETURN\nELSE\nUSER_R=1/(USER_N-1)\nENDIF\nRETURN", nil},
		{"empty known branch returns", "USER_N=1\nIF USER_N\nELSE\nUSER_R=1/(USER_N-1)\nENDIF\nRETURN", nil},
		{"known SIF skips return", "USER_N=0\nSIF USER_N\nRETURN\nUSER_R=1/USER_N\nRETURN", []string{"zero"}},
		{"known SIF returns", "USER_N=1\nSIF USER_N\nRETURN\nUSER_R=1/(USER_N-1)\nRETURN", nil},
		{"unknown branch returns", "USER_N=0\nIF RAND:2\nUSER_N=1\nENDIF\nUSER_R=1/USER_N\nRETURN", nil},
		{"branch writes stay isolated", "USER_N=1\nIF RAND:2\nUSER_N=0\nUSER_R=1/USER_N\nELSE\nUSER_R=1/USER_N\nENDIF\nRETURN", nil},
		{"different writes both fail", "IF RAND:2\nUSER_N=0\nELSE\nUSER_N=0\nENDIF\nUSER_R=1/USER_N\nRETURN", []string{"zero"}},
		{"condition fails first", "USER_N=0\nIF 1/USER_N\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF\nRETURN", []string{"zero"}},
		{"unsafe condition", "USER_N=0\nIF USER_UNKNOWN()\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF\nRETURN", nil},
		{"shadowed random", "#DIM RAND\nUSER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF\nRETURN", nil},
		{"string shadow", "#DIMS RAND\nUSER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF\nRETURN", nil},
		{"zero random bound", "USER_N=0\nIF RAND:0\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF\nRETURN", nil},
		{"returning loop", "USER_N=0\nWHILE RAND:2\nUSER_R=1/USER_N\nWEND\nRETURN", nil},
		{"incomplete branch", "USER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nRETURN", nil},
		{"orphan branch", "USER_N=0\nELSE\nUSER_R=1/USER_N\nENDIF\nRETURN", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := append([]string{"@USER_F", "#DIM USER_N", "#DIM USER_R"}, strings.Split(test.body, "\n")...)
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			function, ok := CurrentSourceFunction(NewCFGAuthority(context, nil), "USER_F")
			if !ok {
				t.Fatal("source function unavailable")
			}
			faults, got := summaryTerminalBranchFaultWithActuals(function, nil, nil)
			if got != (len(test.want) > 0) {
				t.Fatalf("certified = %v, faults = %+v", got, faults)
			}
			if len(faults) != len(test.want) {
				t.Fatalf("faults = %+v, want %v", faults, test.want)
			}
			for i, fault := range faults {
				if fault.Kind != test.want[i] || fault.Line.ID == 0 || fault.Line.Identity == "" || fault.Line.SHA256 == "" {
					t.Fatalf("fault %d = %+v, want %s with source", i, fault, test.want[i])
				}
			}
		})
	}
}

func TestSummaryTerminalBranchesForkDataTableState(t *testing.T) {
	for _, test := range []struct {
		name, falseBranch string
		want              bool
	}{
		{"both branches fail", `DT_COLUMN_OPTIONS "d","id",DEFAULT,1/USER_N`, true},
		{"one branch returns", `DT_COLUMN_OPTIONS "d","id",DEFAULT,1`, false},
		{"one branch releases table", "DT_RELEASE \"d\"\n" + `DT_COLUMN_OPTIONS "d","id",DEFAULT,1/USER_N`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := []string{"@USER_F", "#DIM USER_N", `DT_RELEASE "d"`, `DT_CREATE "d"`, "USER_N=0", "IF RAND:2",
				`DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "ELSE"}
			texts = append(texts, strings.Split(test.falseBranch, "\n")...)
			texts = append(texts, "ENDIF", "RETURN")
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			function, ok := CurrentSourceFunction(NewCFGAuthority(context, nil, EngineEmueraEM), "USER_F")
			if !ok {
				t.Fatal("source function unavailable")
			}
			faults, ok := summaryTerminalBranchFaultWithActuals(function, nil, nil)
			if ok != test.want {
				t.Fatalf("certified = %v, faults = %+v", ok, faults)
			}
			if test.want && (len(faults) != 2 || faults[0].Kind != "type" || faults[1].Kind != "zero") {
				t.Fatalf("unexpected failures: %+v", faults)
			}
		})
	}
}
