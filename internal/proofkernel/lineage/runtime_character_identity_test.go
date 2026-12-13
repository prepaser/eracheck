package lineage

import "testing"

func TestCharacterIdentityWitness(t *testing.T) {
	for _, test := range []struct {
		name        string
		nodes       []string
		fact        string
		origin, use int
		want        bool
	}{
		{
			name:  "straight line implicit target",
			nodes: []string{"CFLAG:0 = 2", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 1, want: true,
		},
		{
			name:  "unrelated assignment",
			nodes: []string{"CFLAG:0 = 2", "VALUE = 1", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 2,
		},
		{
			name:  "target reassignment",
			nodes: []string{"CFLAG:0 = 2", "TARGET = 1", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 2,
		},
		{
			name:  "embedded call",
			nodes: []string{"CFLAG:0 = 2", "CALL SET_TARGET", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 2,
		},
		{
			name:  "character mutation",
			nodes: []string{"CFLAG:0 = 2", "DELALLCHARA", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 2,
		},
		{
			name:  "explicit selector is not implicit",
			nodes: []string{"CFLAG:TARGET:0 = 2", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 1,
		},
		{
			name:  "rank two fact",
			nodes: []string{"CFLAG:TARGET:0 = 2", "IF CFLAG:TARGET:0 != 2"},
			fact:  "$ARRAY:CFLAG:0:0", origin: 0, use: 1,
		},
		{
			name:  "unresolved colon method before read",
			nodes: []string{"CFLAG:0 = 2", "IF USER:0 + CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 1,
		},
		{
			name:  "read does not consume fact",
			nodes: []string{"CFLAG:0 = 2", "IF FLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 1,
		},
		{
			name:  "dynamic origin value",
			nodes: []string{"CFLAG:0 = VALUE", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 1,
		},
		{
			name:  "dynamic read index",
			nodes: []string{"CFLAG:0 = 2", "IF CFLAG:INDEX != 2"},
			fact:  "$ARRAY:CFLAG:0", origin: 0, use: 1,
		},
		{
			name:  "invalid fact rank",
			nodes: []string{"CFLAG:0 = 2", "IF CFLAG:0 != 2"},
			fact:  "$ARRAY:CFLAG:0:0", origin: 0, use: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := make([]Node, len(test.nodes))
			for index, source := range test.nodes {
				nodes[index] = Node{Source: source}
			}
			got := VerifyCharacterIdentity(CharacterIdentityWitness{
				CFG: CFGCertificate{Nodes: nodes}, OriginNode: test.origin, UseNode: test.use, Fact: test.fact,
			})
			if got != test.want {
				t.Fatalf("VerifyCharacterIdentity() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCharacterIdentityRejectsInvalidBounds(t *testing.T) {
	result := DiagnoseCharacterIdentity(CharacterIdentityWitness{
		CFG:        CFGCertificate{Nodes: []Node{{Source: "CFLAG:0 = 2"}}},
		OriginNode: 0, UseNode: 1, Fact: "$ARRAY:CFLAG:0",
	})
	if result.Certified || result.Failure.Kind != CharacterIdentityInvalidRange {
		t.Fatalf("diagnostic = %#v", result)
	}
}

func TestCharacterIdentityDiagnosticReportsBoundary(t *testing.T) {
	result := DiagnoseCharacterIdentity(CharacterIdentityWitness{
		CFG:        CFGCertificate{Nodes: []Node{{Source: "CFLAG:0 = 2"}, {Source: "TARGET = 1"}, {Source: "IF CFLAG:0 != 2"}}},
		OriginNode: 0, UseNode: 2, Fact: "$ARRAY:CFLAG:0",
	})
	if result.Certified || result.Failure.Kind != CharacterIdentityControlFlow || result.Failure.Node != 1 {
		t.Fatalf("diagnostic = %#v", result)
	}
}
