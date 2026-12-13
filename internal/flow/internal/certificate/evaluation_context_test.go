package certificate

import (
	"sync"
	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestEvaluationContextSnapshotAndAuthority(t *testing.T) {
	policy := pkpolicy.DefaultNamePolicy()
	syntax := pkpolicy.DefaultSyntaxPolicy()
	reader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true},
	}}
	catalog := proofsource.CompileDeclarationSnapshot(reader, policy)
	context := graph.NewContext(catalog)
	authority := graph.NewCFGAuthority(context, syntax, pkvalue.EngineEmueraEM)
	proof := &SourceAuthorities{CfgAuthority: authority}
	digest, identity, ok := proof.CertificateEvaluationContext("MAIN")
	if !ok || digest != catalog.SourceRevision() || identity != "main.erb:1:@MAIN" {
		t.Fatalf("evaluation context = %q, %q, %t", digest, identity, ok)
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 25 {
				if d, id, valid := proof.CertificateEvaluationContext("MAIN"); !valid || d != digest || id != identity {
					t.Errorf("evaluation context = %q, %q, %t", d, id, valid)
				}
			}
		})
	}
	workers.Wait()
	if _, _, valid := proof.CertificateEvaluationContext("UNKNOWN"); valid {
		t.Fatal("unknown function received a context")
	}

	otherReader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@OTHER", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true},
	}}
	otherCatalog := proofsource.CompileDeclarationSnapshot(otherReader, policy)
	otherContext := graph.NewContext(otherCatalog)
	otherAuthority := graph.NewCFGAuthority(otherContext, syntax, pkvalue.EngineEmueraEM)
	*authority.FunctionAvailability() = *otherAuthority.FunctionAvailability()
	if _, _, valid := proof.CertificateEvaluationContext("MAIN"); valid {
		t.Fatal("cached context accepted substituted function availability")
	}
	proof.CfgAuthority = otherAuthority
	if _, id, valid := proof.CertificateEvaluationContext("OTHER"); !valid || id != "main.erb:1:@OTHER" {
		t.Fatalf("replacement context = %q, %t", id, valid)
	}
	otherContext.Release()
	if _, _, valid := proof.CertificateEvaluationContext("OTHER"); valid {
		t.Fatal("cached context survived source release")
	}
	context.Release()
}

func TestEvaluationContextDoesNotCacheMutableSource(t *testing.T) {
	policy := pkpolicy.DefaultNamePolicy()
	reader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true},
	}}
	catalog := proofsource.CompileDeclarations(reader, policy)
	context := graph.NewContext(catalog)
	defer context.Release()
	proof := &SourceAuthorities{CfgAuthority: graph.NewCFGAuthority(context, pkpolicy.DefaultSyntaxPolicy(), pkvalue.EngineEmueraEM)}
	if _, _, valid := proof.CertificateEvaluationContext("MAIN"); !valid {
		t.Fatal("initial source was not accepted")
	}
	reader.lines[1].Text = "PRINTL changed"
	if _, _, valid := proof.CertificateEvaluationContext("MAIN"); valid {
		t.Fatal("modified source retained its evaluation context")
	}
}

func TestCallSignatureCacheBindsSourceAndReturnsDetachedArguments(t *testing.T) {
	policy := pkpolicy.DefaultNamePolicy()
	syntax := pkpolicy.DefaultSyntaxPolicy()
	reader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN(USER_A,USER_S)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "#DIM USER_A", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "#DIMS USER_S", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: "RETURNF 0", Active: true},
	}}
	catalog := proofsource.CompileDeclarationSnapshot(reader, policy)
	context := graph.NewContext(catalog)
	authority := graph.NewCFGAuthority(context, syntax, pkvalue.EngineEmueraEM)
	proof := &SourceAuthorities{CfgAuthority: authority}
	kinds, method, ok := proof.CertificateCallSignature("MAIN")
	if !ok || !method || len(kinds) != 2 || kinds[0] != pkvalue.IntegerValue || kinds[1] != pkvalue.StringValue {
		t.Fatalf("signature = %v, %t, %t", kinds, method, ok)
	}
	if kind, arity, valid := proof.CertificateSourceMethodType("MAIN"); !valid || kind != pkvalue.IntegerValue || arity != 2 {
		t.Fatalf("method metadata = %v, %d, %t", kind, arity, valid)
	}
	kinds[0] = pkvalue.StringValue
	kinds, method, ok = proof.CertificateCallSignature("MAIN")
	if !ok || !method || len(kinds) != 2 || kinds[0] != pkvalue.IntegerValue {
		t.Fatalf("mutated cached signature = %v, %t, %t", kinds, method, ok)
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 25 {
				args, isMethod, valid := proof.CertificateCallSignature("MAIN")
				if !valid || !isMethod || len(args) != 2 || args[0] != pkvalue.IntegerValue {
					t.Errorf("concurrent signature = %v, %t, %t", args, isMethod, valid)
				}
			}
		})
	}
	workers.Wait()
	otherReader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@OTHER", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true},
	}}
	otherContext := graph.NewContext(proofsource.CompileDeclarationSnapshot(otherReader, policy))
	other := graph.NewCFGAuthority(otherContext, syntax, pkvalue.EngineEmueraEM)
	*authority.FunctionAvailability() = *other.FunctionAvailability()
	if _, _, valid := proof.CertificateCallSignature("MAIN"); valid {
		t.Fatal("cached signature accepted foreign availability")
	}
	if _, _, valid := proof.CertificateSourceMethodType("MAIN"); valid {
		t.Fatal("cached method metadata accepted foreign availability")
	}
	proof.CfgAuthority = other
	if args, isMethod, valid := proof.CertificateCallSignature("OTHER"); !valid || isMethod || len(args) != 0 {
		t.Fatalf("replacement signature = %v, %t, %t", args, isMethod, valid)
	}
	otherContext.Release()
	if _, _, valid := proof.CertificateCallSignature("OTHER"); valid {
		t.Fatal("cached signature survived source release")
	}
	context.Release()
}

func TestCallSignatureDoesNotCacheMutableSource(t *testing.T) {
	policy := pkpolicy.DefaultNamePolicy()
	reader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN(USER_A)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_A", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
	}}
	catalog := proofsource.CompileDeclarations(reader, policy)
	context := graph.NewContext(catalog)
	defer context.Release()
	proof := &SourceAuthorities{CfgAuthority: graph.NewCFGAuthority(context, pkpolicy.DefaultSyntaxPolicy(), pkvalue.EngineEmueraEM)}
	if kinds, _, ok := proof.CertificateCallSignature("MAIN"); !ok || len(kinds) != 1 || kinds[0] != pkvalue.IntegerValue {
		t.Fatalf("initial signature = %v, %t", kinds, ok)
	}
	reader.lines[1].Text = "#DIMS USER_A"
	if _, _, ok := proof.CertificateCallSignature("MAIN"); ok {
		t.Fatal("modified source retained its old signature")
	}
}
