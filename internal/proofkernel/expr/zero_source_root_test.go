package expr

import "testing"

func TestRandomConstructionRequiresCompatibility(t *testing.T) {
	for _, test := range []struct {
		name           string
		known, enabled bool
	}{
		{"unknown", false, false},
		{"disabled", true, false},
		{"enabled", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			random := b.array("RAND", b.integer(0))
			condition, alternative := b.integer(0), b.integer(0)
			b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: random, Third: alternative})
			branch := uint32(len(b.nodes) - 1)
			root := b.binary("+", b.binary("/", b.integer(1), b.integer(0)), branch)
			certificate := b.certificate(root)
			certificate.Source = "1/0+(0?RAND:0#0)"
			certificate.RandCompatibilityKnown, certificate.RandCompatibility = test.known, test.enabled
			if got := HasLiteralZeroDivision(certificate); got != test.enabled {
				t.Fatalf("literal zero = %v, want %v", got, test.enabled)
			}
		})
	}
}

func TestRandomStringConstructionPrecedesReduction(t *testing.T) {
	for _, profile := range []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824} {
		for _, enabled := range []bool{false, true} {
			for _, reverse := range []bool{false, true} {
				b := newLegacyLoadReductionBuilder()
				random := b.array("RAND", b.string("missing"))
				condition, fallback := b.integer(0), b.integer(0)
				b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: random, Third: fallback})
				branch := uint32(len(b.nodes) - 1)
				zero := b.binary("/", b.integer(1), b.integer(0))
				root := b.binary("+", zero, branch)
				source := `1/0+(0?RAND:"missing"#0)`
				if reverse {
					root = b.binary("+", branch, zero)
					source = `(0?RAND:"missing"#0)+1/0`
				}
				c := b.certificate(root)
				c.Profile, c.Source = profile, source
				c.RandCompatibilityKnown, c.RandCompatibility = true, enabled
				if got, want := HasLiteralZeroDivision(c), enabled && !reverse; got != want {
					t.Errorf("profile=%d enabled=%v source=%s: zero=%v, want %v", profile, enabled, source, got, want)
				}
				if got, want := HasZeroDivision(c), enabled && !reverse; got != want {
					t.Errorf("profile=%d enabled=%v source=%s: runtime zero=%v, want %v", profile, enabled, source, got, want)
				}
			}
		}
	}
}

func TestZeroDivisionRequiresAuthenticatedWholeSource(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	numerator, denominator := b.integer(1), b.integer(0)
	division := b.binary("/", numerator, denominator)
	root := b.binary("+", numerator, division)
	certificate := b.certificate(root)
	certificate.Source = "1+1/0"
	certificate.SourceRoot = root
	if !HasZeroDivision(certificate) || !HasLiteralZeroDivision(certificate) {
		t.Fatal("source-bound whole-expression fault was rejected")
	}

	subtree := certificate
	subtree.Root = division
	if HasZeroDivision(subtree) || HasLiteralZeroDivision(subtree) {
		t.Fatal("subtree was accepted as a whole-expression zero proof")
	}
	value := certificate
	value.Root = numerator
	if got, ok := Verify(value); !ok || got != Constant(1) {
		t.Fatalf("source-bound subtree value = %v, %v", got, ok)
	}

	detached := newLegacyLoadReductionBuilder()
	sourceRoot := detached.integer(42)
	otherRoot := detached.binary("/", detached.integer(1), detached.integer(0))
	unbound := detached.certificate(otherRoot)
	unbound.Source, unbound.SourceRoot = "42", sourceRoot
	if HasZeroDivision(unbound) || HasLiteralZeroDivision(unbound) {
		t.Fatal("detached fault was accepted for unrelated source")
	}
}

func TestRuntimeZeroDivisionRequiresWholeExpressionConstruction(t *testing.T) {
	for _, valid := range []bool{false, true} {
		for _, zeroFirst := range []bool{false, true} {
			b := newLegacyLoadReductionBuilder()
			arg, text := b.string("x"), `"x"`
			if valid {
				arg, text = b.integer(1), "1"
			}
			call := b.call("ABS", arg)
			condition, fallback := b.integer(0), b.integer(0)
			b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: call, Third: fallback})
			conditional := uint32(len(b.nodes) - 1)
			zero := b.binary("/", b.integer(1), b.integer(0))
			root := b.binary("+", conditional, zero)
			source := `(0?ABS(` + text + `)#0)+1/0`
			if zeroFirst {
				root = b.binary("+", zero, conditional)
				source = `1/0+(0?ABS(` + text + `)#0)`
			}
			c := b.certificate(root)
			c.Source = source
			if !VerifySourceExpression(source, c) {
				t.Fatalf("source %q failed to authenticate", source)
			}
			if got := HasZeroDivision(c); got != valid {
				t.Errorf("%s: zero division = %v, want %v", source, got, valid)
			}
		}
	}
}
