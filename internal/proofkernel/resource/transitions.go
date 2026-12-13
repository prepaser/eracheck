package resource

import (
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"strings"
)

type Transition struct {
	Name string
	Next Value
}

func Transitions(input string, profile EngineProfile, names NamePolicy, syntax SyntaxPolicy, authority *source.FunctionAvailability) ([]Transition, bool) {
	command, args, kind, ok := resourceStateCallWithPolicy(input, names, syntax)
	if !ok || len(args) == 0 {
		return nil, false
	}
	contract, ok := resourceVerifierContractForPolicy(command, kind, profile, args, names, syntax, authority)
	if !ok || contract.Disposition != "modeled" {
		return nil, false
	}
	family, operation, ok := resourceStateContract(contract)
	if !ok || operation != "resource-create" && operation != "resource-release" {
		return nil, false
	}
	resourceKey, ok := resourceWitnessKeyWithPolicy(family, args[0], names, syntax, profile)
	if !ok {
		return nil, false
	}
	v := Constant(1)
	if operation == "resource-release" {
		v = Constant(0)
	}
	state := "$STATE:" + resourceFamilyName(family) + ":" + resourceKey
	if !VerifyResourceState(ResourceStateWitness{Source: input, Engine: profile, NamePolicy: names, SyntaxPolicy: syntax, Authority: authority, Family: family, Key: resourceKey, Value: v}) {
		return nil, false
	}
	transitions := []Transition{{Name: state, Next: v}}
	if family == "sprite" && (operation == "resource-release" || strings.ToUpper(strings.TrimSpace(command)) == "SPRITEANIMECREATE") {
		transitions = append(transitions, Transition{Name: "$STATE:SPRITEANIME:" + resourceKey, Next: v})
	}
	return transitions, true
}

func resourceFamilyName(family string) string {
	switch family {
	case "map":
		return "MAP"
	case "xml":
		return "XML"
	case "datatable":
		return "DT"
	case "graphics":
		return "GRAPHICS"
	case "sprite":
		return "SPRITE"
	default:
		return ""
	}
}
