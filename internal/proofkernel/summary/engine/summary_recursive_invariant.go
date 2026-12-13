package engine

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// The seed describes values of completed returns only. It does not prove that
// a call terminates. The existing transfer must preserve it at the fixed point.
func (c *summaryVerificationContext) seedRecursiveReturnValues() {
	for _, component := range c.recursiveComponents {
		members := make(map[string]bool, len(component))
		for _, name := range component {
			members[name] = true
		}
		var candidate Value
		var context *graph.Context
		found := false
		valid := true
		for _, name := range component {
			function := c.functionByName[name]
			authority := function.CFG.Authority
			if authority == nil && function.Context != nil {
				authority = NewCFGAuthorityWithSyntax(function.Context, nil, function.SyntaxPolicy, function.Profile)
			}
			if authority != nil && context == nil {
				context = authority.Context()
			}
			if authority == nil || !authority.Valid() || authority.Context() == nil || authority.Context() != context || c.nameCounts[name] != 1 || !c.signatureFor(function) || !c.callClaims[name] || c.programs[name].unsupported || function.ReturnDirective != "#FUNCTION" || function.StringReturn {
				valid = false
				break
			}
			source, _, ok := CurrentCallee(authority, function.Name)
			source.Debug = function.Debug
			if !ok || summaryDefinitionSourceDigest(source) != summaryDefinitionSourceDigest(function) || source.NamePolicy != function.NamePolicy || source.SyntaxPolicy != function.SyntaxPolicy || source.Profile != function.Profile {
				valid = false
				break
			}
			if _, complete := summaryFunctionSourceDeclarations(function); !complete || c.compiled[name] == nil {
				valid = false
				break
			}
			reachable := make([]bool, len(function.CFG.Nodes)+1)
			queue := []int{0}
			reachable[0] = true
			for len(queue) != 0 {
				at := queue[0]
				queue = queue[1:]
				for _, successor := range c.compiled[name].Successors(at) {
					if int(successor) >= len(reachable) {
						valid = false
						break
					}
					if !reachable[successor] {
						reachable[successor] = true
						queue = append(queue, int(successor))
					}
				}
			}
			if !valid || reachable[len(function.CFG.Nodes)] {
				valid = false
				break
			}
			returns := 0
			for _, raw := range function.CFG.Nodes {
				node := graph.AuthenticateNodeWithSyntax(raw, function.NamePolicy, function.SyntaxPolicy, function.Profile)
				if node.Command == "RETURNF" {
					returns++
					ref, parsed := syntax.Parse(syntax.NewArena(), node.Operand(), function.NamePolicy, function.SyntaxPolicy)
					if !parsed {
						valid = false
						break
					}
					if ref.Kind() == syntax.Call && members[c.functionKey(ref.Symbol())] {
						if _, builtin := verifierContractForCall(ref.Symbol(), contracts.VerifierMethodKind, function.Profile, int(ref.Node().Count)); builtin {
							valid = false
							break
						}
						continue
					}
					value, status := syntax.EvaluateConstant(ref, nil, function.NamePolicy)
					if status != syntax.ConstantKnown || value.Kind != IntegerValue || !value.Constant() || found && value != candidate {
						valid = false
						break
					}
					candidate, found = value, true
					continue
				}
				if node.Command != "IF" && node.Command != "ELSEIF" && node.Command != "SIF" && node.Command != "ELSE" && node.Command != "ENDIF" && !strings.HasPrefix(node.Command, "#") {
					valid = false
					break
				}
			}
			if !valid || returns == 0 {
				valid = false
				break
			}
		}
		if !valid || !found {
			continue
		}
		for _, name := range component {
			state := c.states[name]
			state.returnKnown, state.returnValue, state.returnInvariant = true, candidate, true
			c.states[name] = state
		}
	}
}
