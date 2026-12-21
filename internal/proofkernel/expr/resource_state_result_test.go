package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func TestResourceStateResultFactKeys(t *testing.T) {
	for _, tc := range []struct {
		family string
		arg    Value
		want   string
	}{
		{"map", String("item"), "$STATE:MAP:item"},
		{"xml", String("item"), "$STATE:XML:item"},
		{"xml", Constant(2), "$STATE:XML:2"},
		{"datatable", String("item"), "$STATE:DT:item"},
		{"graphics", Constant(2), "$STATE:GRAPHICS:2"},
		{"sprite", String("asset"), "$STATE:SPRITE:ASSET"},
		{"sprite", Constant(2), ""},
		{"unknown", String("item"), ""},
	} {
		if key, ok := resourceStateResultFactKey(tc.family, tc.arg); key != tc.want || ok != (tc.want != "") {
			t.Errorf("%s(%v) = %q, %v", tc.family, tc.arg, key, ok)
		}
	}
}

func TestResourceStateLiteralArguments(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "item"}}, Args: []uint32{1}}
	args := []Value{String("item")}
	if !literalResourceStateCallArgs(c, ExprNode{Count: 1}, args) || literalResourceStateCallArgs(c, ExprNode{}, args) || literalResourceStateCallArgs(c, ExprNode{First: 2, Count: 1}, args) {
		t.Fatal("incorrect resource argument bounds")
	}
}

func TestStateResultProfilesAndValues(t *testing.T) {
	both := contracts.StateResultProfiles{EmueraEM: true, Emuera1824: true}
	if !stateResultProfileSupported(both, EngineCommon) || !stateResultProfileSupported(both, EngineEmueraEM) || !stateResultProfileSupported(both, EngineEmuera1824) || stateResultProfileSupported(both, EngineProfile(255)) {
		t.Fatal("state result profile selection failed")
	}
	for _, test := range []struct {
		result contracts.StateResult
		want   Value
		ok     bool
	}{
		{contracts.StateResult{Kind: contracts.StateResultInteger, Integer: 3}, Constant(3), true},
		{contracts.StateResult{Kind: contracts.StateResultString, String: "x"}, String("x"), true},
		{contracts.StateResult{}, Unknown(), false},
	} {
		got, ok := stateResultValue(test.result)
		if ok != test.ok || test.ok && got != test.want {
			t.Fatalf("state result = %#v, %v; want %#v, %v", got, ok, test.want, test.ok)
		}
	}
}
