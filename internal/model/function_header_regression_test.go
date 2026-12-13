package model

import "testing"

func TestFunctionHeaderPreservesQuotedDefaultsAndTerms(t *testing.T) {
	tests := []struct {
		source, term string
	}{
		{`@F(ARG:STRLENS("a=b"))`, `ARG:STRLENS("a=b")`},
		{`@F(ARG:STRLENS("a b"))`, `ARG:STRLENS("a b")`},
		{`@F(ARG:STRLENS("\""))`, `ARG:STRLENS("\"")`},
	}
	for _, test := range tests {
		header := ParseFunctionHeader(test.source)
		if header.Error != "" || len(header.Parameters) != 1 || header.Parameters[0].Term != test.term {
			t.Fatalf("ParseFunctionHeader(%q) = %+v, want term %q", test.source, header, test.term)
		}
	}
}

func TestFunctionHeaderUsesSeparateVariableAndFunctionCasePolicies(t *testing.T) {
	header := ParseFunctionHeaderWithPolicies(`@F(ARG:abs(1), VALUE, ARG:value^abs(1), LOCAL@other)`, false, true)
	if header.Error != "" || len(header.Parameters) != 4 {
		t.Fatalf("header = %+v", header)
	}
	if got := header.Parameters[0].Term; got != "ARG:abs(1)" {
		t.Fatalf("function term = %q", got)
	}
	if got := header.Parameters[1].Term; got != "VALUE:0" {
		t.Fatalf("variable term = %q", got)
	}
	if got := header.Parameters[2].Term; got != "ARG:VALUE^abs(1)" {
		t.Fatalf("bitwise term = %q", got)
	}
	if got := header.Parameters[3].Term; got != "LOCAL@other:0" {
		t.Fatalf("qualified term = %q", got)
	}
	if got := header.Parameters[3].Name; got != "LOCAL@other" {
		t.Fatalf("qualified name = %q", got)
	}
}

func TestFunctionHeaderUsesOrdinalVariablePolicy(t *testing.T) {
	policy := NamePolicyForRuntime(RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: TriEnabled, CompatiFunctionNoignoreCase: TriDisabled})
	header := ParseFunctionHeaderWithNamePolicy(`@F(XS, Xſ)`, policy)
	if len(header.Parameters) != 2 || header.Parameters[0].Name != "XS" || header.Parameters[1].Name != "Xſ" {
		t.Fatalf("ordinal variable names = %#v", header.Parameters)
	}
}

func TestFunctionHeaderPreservesFunctionSubnamesAndTrailingComma(t *testing.T) {
	header := ParseFunctionHeader(`@F[1, A,]`)
	if header.Error != "" || len(header.Subnames) != 2 {
		t.Fatalf("header = %+v", header)
	}
	if header.Subnames[0] != "1" || header.Subnames[1] != "A" {
		t.Fatalf("subnames = %#v", header.Subnames)
	}
	if header := ParseFunctionHeader(`@F[A,,]`); header.Error != "function subname cannot be omitted" {
		t.Fatalf("missing omitted-subname error: %+v", header)
	}
}

func TestFunctionHeaderRejectsOmittedFormals(t *testing.T) {
	for _, source := range []string{"@F(,)", "@F(,ARG)", "@F(ARG,,ARG)", "@F(ARG,,)"} {
		if header := ParseFunctionHeader(source); header.Error != FunctionArgumentOmittedError {
			t.Fatalf("%q: header = %+v", source, header)
		}
	}
	for _, source := range []string{"@F()", "@F(ARG,)", "@F(ARG,ARGS)"} {
		if header := ParseFunctionHeader(source); header.Error != "" {
			t.Fatalf("%q: header = %+v", source, header)
		}
	}
}
