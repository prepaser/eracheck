package cfg

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestSelectCaseArgumentConstructionKeepsPossibleEffects(t *testing.T) {
	for _, test := range []struct {
		name, firstCase, secondCase string
		available                   map[string]bool
		construction                bool
	}{
		{"same-case-builtin", `CASE 1, GETNUM(ITEMPRICE,"KEY",++USER_X)`, "", nil, true},
		{"later-case-builtin", "CASE 1", `CASE 2, GETNUM(ITEMPRICE,"KEY",++USER_X)`, nil, true},
		{"plain-increment-skipped", "CASE 1, ++USER_X", "", nil, false},
		{"user-method-not-folded", "CASE 1, CHANGE()", "", map[string]bool{"CHANGE": true}, false},
		{"unknown-engine-extension", "CASE 1, CHANGE()", "", map[string]bool{"CHANGE": true}, true},
		{"pure-abs", "CASE 1, ABS(2)", "", map[string]bool{}, false},
		{"abs-override", "CASE 1, ABS(2)", "", map[string]bool{"ABS": true}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []Node{testCFGNode("SELECTCASE 1"), testCFGNode(test.firstCase), testCFGNode("PRINTL first")}
			if test.secondCase != "" {
				nodes = append(nodes, testCFGNode(test.secondCase), testCFGNode("PRINTL second"))
			}
			nodes = append(nodes, testCFGNode("ENDSELECT"), testCFGNode("RETURN"))
			nodes[0].ConstKnown, nodes[0].Constant = true, 1
			if test.name == "user-method-not-folded" {
				nodes[1].Source.Model.BindMetadataFunctions(map[string]flowir.Function{"CHANGE": {Expression: true, Definite: true}}, nil, true)
			}
			context := NewCFGBuildContext(nodes, test.available, false)
			nodes, edges, _ := BuildFunctionCFGTopologyWithContextIn(nodes, context, nil)
			context.ApplyStructuredEdges(nodes, edges)
			if edges[0].Has(1) || !edges[0].Has(2) {
				t.Fatalf("known first match changed runtime paths: %#v", edges[0].Targets())
			}
			if got := nodes[0].CaseConstructionMayMutate; got != test.construction {
				t.Fatalf("construction mutation = %v", got)
			}
		})
	}
}

func TestSelectCaseArgumentConstructionIncludesNestedBlocks(t *testing.T) {
	nodes := []Node{
		testCFGNode("SELECTCASE 1"),
		testCFGNode("CASE 1"),
		testCFGNode("QUIT"),
		testCFGNode("CASEELSE"),
		testCFGNode("SELECTCASE 2"),
		testCFGNode(`CASE 2, GETNUM(ITEMPRICE,"KEY",++USER_X)`),
		testCFGNode("PRINTL inner"),
		testCFGNode("ENDSELECT"),
		testCFGNode("ENDSELECT"),
		testCFGNode("RETURN"),
	}
	context := NewCFGBuildContext(nodes, nil, false)
	nodes, edges, _ := BuildFunctionCFGTopologyWithContextIn(nodes, context, nil)
	context.ApplyStructuredEdges(nodes, edges)
	if !nodes[0].CaseConstructionMayMutate || !nodes[4].CaseConstructionMayMutate {
		t.Fatalf("construction effects not recorded on nested and outer SELECTCASE")
	}
}
