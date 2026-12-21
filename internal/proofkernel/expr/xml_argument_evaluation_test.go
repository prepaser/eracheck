package expr

import (
	"math"
	"reflect"
	"testing"
)

func TestXMLArgumentPrefixKeepsMethodBeforeDocument(t *testing.T) {
	certificate := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "/root", Value: String("/root")},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "<node/>", Value: String("<node/>")},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
	}}
	call := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "XML_ADDNODE", First: 0, Count: 5}
	args := []uint32{1, 2, 3, 4, 5}
	got := evaluatedCallArguments(certificate, call, args)
	want := []uint32{4, 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("prefix = %v, want %v", got, want)
	}
}

func TestXMLSetArgumentPrefixFollowsRuntimeOrder(t *testing.T) {
	base := []ExprNode{
		{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "/root", Value: String("/root")},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "value", Value: String("value")},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
	}
	call := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "XML_SET", Count: 5}
	args := []uint32{1, 2, 3, 4, 5}
	facts := factMap{"$STATE:XML:1": {Value: Constant(1), Auth: "xml"}}
	base = append(base, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:XML:1", Value: Constant(1), Auth: "xml", Present: true})
	certificate := ExprCertificate{Nodes: base, Facts: facts}
	if got, want := evaluatedCallArguments(certificate, call, args), []uint32{1, 2, 4, 5, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("valid XML_SET order = %v, want %v", got, want)
	}
	base[2].Symbol = "/["
	base[2].Value = String("/[")
	certificate.Nodes = base
	if got, want := evaluatedCallArguments(certificate, call, args), []uint32{1, 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("invalid XPath prefix = %v, want %v", got, want)
	}
	certificate.Nodes[1].Symbol = "<root/>"
	certificate.Nodes[1].Value = String("<root/>")
	certificate.Nodes[1].Kind = ExprString
	certificate.Facts = nil
	if got, want := evaluatedCallArguments(certificate, call, args), []uint32{1, 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("literal XML invalid XPath prefix = %v, want %v", got, want)
	}
}

func TestResourceGateRequiresAuthenticatedStateFact(t *testing.T) {
	call := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GSETCOLOR", First: 0, Count: 4}
	args := []uint32{1, 2, 3, 4}
	nodes := make([]ExprNode, 6)
	nodes[1] = ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)}
	nodes[5] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:GRAPHICS:0", Value: Constant(1), Present: true}
	untrusted := ExprCertificate{Nodes: nodes, Facts: factMap{"$STATE:GRAPHICS:0": {Value: Constant(1), Auth: "state"}}}
	if known, present := resourceCallState(untrusted, call, args); known || present {
		t.Fatalf("unauthenticated state fact was accepted: known=%v present=%v", known, present)
	}
	trusted := untrusted
	trusted.Nodes = append([]ExprNode(nil), nodes...)
	trusted.Nodes[5].Auth = "state"
	if known, present := resourceCallState(trusted, call, args); !known || !present {
		t.Fatalf("authenticated state fact was rejected: known=%v present=%v", known, present)
	}
}

func TestSpriteAnimeFrameTailWaitsForValidRectangle(t *testing.T) {
	args := []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9}
	nodes := make([]ExprNode, 13)
	nodes[1] = ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "asset6", Value: String("asset6")}
	for index := 2; index <= 9; index++ {
		nodes[index] = ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}
	}
	nodes[10] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:SPRITE:ASSET6", Value: Constant(1), Auth: "sprite", Present: true}
	nodes[11] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:SPRITEANIME:ASSET6", Value: Constant(1), Auth: "anime", Present: true}
	nodes[12] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:GRAPHICS:1", Value: Constant(1), Auth: "graphics", Present: true}
	call := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SPRITEANIMEADDFRAME", First: 0, Count: 9}
	certificate := ExprCertificate{Nodes: nodes, Facts: factMap{
		"$STATE:SPRITE:ASSET6":      {Value: Constant(1), Auth: "sprite"},
		"$STATE:SPRITEANIME:ASSET6": {Value: Constant(1), Auth: "anime"},
		"$STATE:GRAPHICS:1":         {Value: Constant(1), Auth: "graphics"},
	}}
	if got, want := evaluatedCallArguments(certificate, call, args), args[:6]; !reflect.DeepEqual(got, want) {
		t.Fatalf("sprite frame evaluated %v, want %v", got, want)
	}
	nodes[5].Value = Constant(0)
	certificate.Nodes = nodes
	if got, want := evaluatedCallArguments(certificate, call, args), args[:5]; !reflect.DeepEqual(got, want) {
		t.Fatalf("invalid rectangle evaluated %v, want %v", got, want)
	}
}

func TestGraphicsArgumentPrefixStopsAtRuntimeValidation(t *testing.T) {
	for _, test := range []struct {
		name   string
		symbol string
		values []Value
		want   int
	}{
		{name: "set color", symbol: "GSETCOLOR", values: []Value{Constant(0), Constant(-1), Constant(1), Constant(1)}, want: 2},
		{name: "set color point", symbol: "GSETCOLOR", values: []Value{Constant(0), Constant(0), Constant(math.MaxInt32 + 1), Constant(1)}, want: 3},
		{name: "fill rectangle", symbol: "GFILLRECTANGLE", values: []Value{Constant(0), Constant(math.MaxInt32 + 1), Constant(0), Constant(1), Constant(1)}, want: 2},
		{name: "clear", symbol: "GCLEAR", values: []Value{Constant(0), Constant(-1), Constant(1), Constant(1), Constant(1), Constant(1)}, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := make([]ExprNode, 2+len(test.values))
			args := make([]uint32, len(test.values))
			for index, value := range test.values {
				id := uint32(index + 1)
				args[index] = id
				nodes[id] = ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: value}
			}
			factID := uint32(len(nodes) - 1)
			nodes[factID] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:GRAPHICS:0", Value: Constant(1), Auth: "state", Present: true}
			certificate := ExprCertificate{Profile: EngineEmueraEM, Nodes: nodes, Facts: factMap{"$STATE:GRAPHICS:0": {Value: Constant(1), Auth: "state"}}}
			call := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: test.symbol, Count: uint32(len(args))}
			if got, want := evaluatedCallArguments(certificate, call, args), args[:test.want]; !reflect.DeepEqual(got, want) {
				t.Fatalf("evaluated arguments = %v, want %v", got, want)
			}
		})
	}
}
