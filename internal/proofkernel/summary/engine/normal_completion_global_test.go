package engine

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestNormalCompletionGlobalScalarRequiresSourceAuthority(t *testing.T) {
	for _, test := range []struct {
		name, global, local, assignment string
		want                            bool
	}{
		{"numeric", "#DIM USER_G", "", "USER_G=1", true},
		{"constant", "#DIM CONST USER_G=0", "", "USER_G=1", false},
		{"reference", "#DIM REF USER_G", "", "USER_G=1", false},
		{"dynamic", "#DIM DYNAMIC USER_G", "", "USER_G=1", false},
		{"array", "#DIM USER_G,2", "", "USER_G=1", false},
		{"string", "#DIMS USER_G", "", "USER_G=1", false},
		{"character", "#DIM CHARADATA USER_G", "", "USER_G=1", false},
		{"local shadow", "#DIM USER_G", "#DIM CONST USER_G=0", "USER_G=1", false},
		{"faulting value", "#DIM USER_G", "", "USER_G=1/0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := []string{"@F()", "#FUNCTION"}
			if test.local != "" {
				texts = append(texts, test.local)
			}
			texts = append(texts, test.assignment, "RETURNF 1")
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			global := proofsource.Line{ID: 100, Line: 1, EndLine: 1, Text: test.global, Active: true}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			function := testSummaryFunction("MAIN.ERB", lines, "F")
			function.Context, function.RequireSourceDeclarations = context, true
			function.ReturnDirective, function.RequestCapability, function.ClaimMayReturn = "#FUNCTION", true, true
			function.ClaimReturn = Constant(1)
			function.CFG.Nodes = []graph.Node{{Source: test.assignment}, {Source: "RETURNF 1"}}
			declaration := proofsource.GlobalDeclaration{Identity: "VARS.ERH:1", Source: test.global, SHA256: proofsource.TextDigest(test.global)}
			if authority, ok := context.SourceCatalog().IssueGlobalDeclaration(declaration); ok {
				declaration.SourceAuthority = &authority
			}
			function.GlobalDeclarations = []proofsource.GlobalDeclaration{declaration}
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
			got := verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("F")
			if got != test.want {
				t.Fatalf("normal completion = %v, want %v; fields=%b global=%v", got, test.want, verification.Fields, normalCompletionGlobalScalar(function, "USER_G"))
			}
			if test.want {
				function.GlobalDeclarations[0].Source = "#DIM CONST USER_G=0"
				if normalCompletionGlobalScalar(function, "USER_G") {
					t.Fatal("changed declaration was accepted")
				}
			}
		})
	}
}
