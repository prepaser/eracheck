package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSourceCallSignatureUsesCurrentDeclarations(t *testing.T) {
	for _, test := range []struct {
		name, declaration, directive string
		method, known                bool
		kinds                        []value.ValueKind
	}{
		{"numeric", "#DIM USER_ARG", "", false, true, []value.ValueKind{value.IntegerValue}},
		{"string method", "#DIMS USER_ARG", "#FUNCTION", true, true, []value.ValueKind{value.StringValue}},
		{"reference", "#DIM REF USER_ARG,3", "", false, false, nil},
		{"duplicate declaration", "#DIM USER_ARG\n#DIMS USER_ARG", "", false, false, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			text := []string{"@USER_F(USER_ARG)"}
			if test.directive != "" {
				text = append(text, test.directive)
			}
			text = append(text, strings.Split(test.declaration, "\n")...)
			text = append(text, "RETURN")
			lines := make([]source.Line, len(text))
			for i, line := range text {
				lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: line, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(source.CompileDeclarationSnapshot(reader))
			authority := graph.NewCFGAuthority(context, policy.DefaultSyntaxPolicy(), value.EngineEmueraEM)
			kinds, method, known := SourceCallSignature(authority, "USER_F")
			if known != test.known || known && (method != test.method || !slices.Equal(kinds, test.kinds)) {
				t.Fatalf("kinds=%v method=%t known=%t", kinds, method, known)
			}
			context.Release()
			if _, _, known := SourceCallSignature(authority, "USER_F"); known {
				t.Fatal("released authority still supplies a signature")
			}
		})
	}
}

func TestSourceCallAdmissionPreservesOptionalAndReferenceParameters(t *testing.T) {
	text := []string{"@USER_F(FLAG:1,ARG=1,USER_REF)", "#DIM REF USER_REF,3", "RETURN"}
	lines := make([]source.Line, len(text))
	for i, line := range text {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: line, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	authority := graph.NewCFGAuthority(context, policy.DefaultSyntaxPolicy(), value.EngineEmueraEM)
	signature, known := SourceCallAdmissionSignature(authority, "USER_F")
	if !known || !slices.Equal(signature.Kinds, []value.ValueKind{value.IntegerValue, value.IntegerValue, value.IntegerValue}) ||
		!slices.Equal(signature.Refs, []bool{false, false, true}) || !slices.Equal(signature.Optional, []bool{false, true, false}) {
		t.Fatalf("signature=%+v known=%t", signature, known)
	}
	copy := signature.Clone()
	copy.Refs[2] = false
	if !signature.Refs[2] {
		t.Fatal("signature clone aliases reference metadata")
	}
	context.Release()
	if _, known := SourceCallAdmissionSignature(authority, "USER_F"); known {
		t.Fatal("released authority still supplies admission")
	}
}
