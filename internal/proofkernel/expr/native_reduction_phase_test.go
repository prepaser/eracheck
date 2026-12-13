package expr

import (
	"fmt"
	"testing"
)

func TestNativeReductionPhaseProfiles(t *testing.T) {
	if builtinSkipsReduction(EngineProfile(255), "GETTIME") {
		t.Fatal("unknown runtime accepted a phase claim")
	}
	for _, test := range []struct {
		name   string
		common bool
		modern bool
		legacy bool
	}{
		{"GETTIME", true, true, true},
		{"SAVETEXT", true, true, true},
		{"ISACTIVE", true, true, true},
		{"MAP_EXIST", false, true, false},
		{"ENUMFILES", false, true, false},
		{"EXISTCSV", false, false, false},
		{"SIGN", false, false, false},
		{"GETNUM", false, false, false},
		{"UNKNOWN", false, false, false},
	} {
		for _, profile := range []struct {
			name string
			id   EngineProfile
			want bool
		}{{"common", EngineCommon, test.common}, {"em", EngineEmueraEM, test.modern}, {"legacy", EngineEmuera1824, test.legacy}} {
			t.Run(test.name+"/"+profile.name, func(t *testing.T) {
				if got := builtinSkipsReduction(profile.id, test.name); got != profile.want {
					t.Fatalf("non-foldable = %v, want %v", got, profile.want)
				}
			})
		}
	}
}

func TestNonFoldableCallKeepsLaterLiteralFault(t *testing.T) {
	for _, test := range []struct {
		name, source string
		make         func(*legacyLoadReductionBuilder) uint32
		profiles     []EngineProfile
	}{
		{"time", "GETTIME()", func(b *legacyLoadReductionBuilder) uint32 { return b.call("GETTIME") }, []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824}},
		{"active", "ISACTIVE()", func(b *legacyLoadReductionBuilder) uint32 { return b.call("ISACTIVE") }, []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824}},
		{"map", `MAP_EXIST("x")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("MAP_EXIST", b.string("x")) }, []EngineProfile{EngineEmueraEM}},
		{"save", `SAVETEXT("x",1)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("SAVETEXT", b.string("x"), b.integer(1)) }, []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824}},
	} {
		for _, profile := range test.profiles {
			t.Run(fmt.Sprintf("%s/%d", test.name, profile), func(t *testing.T) {
				b := newLegacyLoadReductionBuilder()
				call, condition, alternative := test.make(b), b.integer(0), b.integer(0)
				b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: call, Third: alternative})
				conditional := uint32(len(b.nodes) - 1)
				root := b.binary("+", conditional, b.binary("/", b.integer(1), b.integer(0)))
				certificate := b.certificate(root)
				certificate.Profile = profile
				certificate.Source = "(0?" + test.source + "#0)+1/0"
				if !VerifySourceExpression(certificate.Source, certificate) {
					t.Fatal("source did not match certificate")
				}
				if !HasLiteralZeroDivision(certificate) {
					t.Fatal("later literal zero division was not certified")
				}
			})
		}
	}
}
