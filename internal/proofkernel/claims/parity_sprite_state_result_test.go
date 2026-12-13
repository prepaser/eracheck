package claims

import "testing"

func TestSpriteStateResultsRequireLiteralAbsentState(t *testing.T) {
	methods := []struct {
		name, source string
		args         []ExprNode
	}{
		{"SPRITEWIDTH", `SPRITEWIDTH("asset")`, []ExprNode{literalStringNode("asset")}},
		{"SPRITEHEIGHT", `SPRITEHEIGHT("asset")`, []ExprNode{literalStringNode("asset")}},
		{"SPRITEPOSX", `SPRITEPOSX("asset")`, []ExprNode{literalStringNode("asset")}},
		{"SPRITEPOSY", `SPRITEPOSY("asset")`, []ExprNode{literalStringNode("asset")}},
		{"SPRITEMOVE", `SPRITEMOVE("asset", 1, 2)`, []ExprNode{literalStringNode("asset"), literalIntegerNode(1), literalIntegerNode(2)}},
		{"SPRITESETPOS", `SPRITESETPOS("asset", 1, 2)`, []ExprNode{literalStringNode("asset"), literalIntegerNode(1), literalIntegerNode(2)}},
	}
	for _, profile := range []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824} {
		for _, method := range methods {
			t.Run(method.name, func(t *testing.T) {
				certificate := spriteStateCertificate(method.name, method.source, method.args, Constant(0), profile)
				if value, ok := Verify(certificate); !ok || value != Constant(0) {
					t.Fatalf("Verify(%s) = %#v, %v", method.source, value, ok)
				}
			})
		}
	}
}

func TestSpriteStateResultsRejectDynamicAndPresentState(t *testing.T) {
	for _, test := range []struct {
		name    string
		args    []ExprNode
		state   Value
		profile EngineProfile
	}{
		{"dynamic argument", []ExprNode{literalStringNode("asset"), dynamicIntegerNode("X", 1), literalIntegerNode(2)}, Constant(0), EngineCommon},
		{"present state", []ExprNode{literalStringNode("asset")}, Constant(1), EngineCommon},
		{"unsupported profile", []ExprNode{literalStringNode("asset")}, Constant(0), EngineCommon + 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			command, source := "SPRITEMOVE", `SPRITEMOVE("asset", 1, 2)`
			if test.name != "dynamic argument" {
				command, source = "SPRITEWIDTH", `SPRITEWIDTH("asset")`
			} else {
				source = `SPRITEMOVE("asset", X, 2)`
			}
			certificate := spriteStateCertificate(command, source, test.args, test.state, test.profile)
			if test.name == "dynamic argument" {
				certificate.Facts.(factMap)["X"] = Fact{Value: Constant(1), Auth: "dynamic"}
				if !VerifySourceExpression(certificate.Source, certificate) {
					t.Fatal("dynamic sprite source did not match its certificate")
				}
				fact := certificate
				fact.Source, fact.Root = "", 2
				if value, ok := Verify(fact); !ok || value != Constant(1) {
					t.Fatalf("dynamic sprite fact = %#v, %v", value, ok)
				}
			}
			if _, ok := Verify(certificate); ok {
				t.Fatalf("uncertified sprite state result accepted: %#v", certificate)
			}
		})
	}
}

func spriteStateCertificate(command, source string, arguments []ExprNode, state Value, profile EngineProfile) ExprCertificate {
	nodes := []ExprNode{{}}
	argumentIDs := make([]uint32, len(arguments))
	for i, argument := range arguments {
		nodes = append(nodes, argument)
		argumentIDs[i] = uint32(len(nodes) - 1)
	}
	stateID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{
		Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:SPRITE:ASSET",
		Value: state, Auth: "sprite-state", Present: true,
	})
	nodes = append(nodes, ExprNode{
		Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: command,
		First: 0, Count: uint32(len(arguments)), Left: stateID,
	})
	return ExprCertificate{
		Nodes: nodes, Args: argumentIDs, Root: uint32(len(nodes) - 1), Source: source,
		Facts:     factMap{"$STATE:SPRITE:ASSET": {Value: state, Auth: "sprite-state"}},
		Contracts: VerifierContracts, Profile: profile,
	}
}
