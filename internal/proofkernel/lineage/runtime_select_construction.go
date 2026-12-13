package lineage

import (
	"strings"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
)

func (v *runtimeFactLineageVerifier) selectConstructionMayMutate(at int, transition RuntimeFactTransition) bool {
	if at < 0 || at >= len(v.nodes) {
		return true
	}
	command, _ := sourceCommandWithPolicy(v.nodes[at].Source, v.syntax)
	if command != "SELECTCASE" {
		return false
	}
	options := proofcfg.TopologyOptions{NamePolicy: v.policy, SyntaxPolicy: v.syntax, Profile: v.profile}
	var nodes []proofcfg.Node
	selected := at
	if v.authority == nil {
		for _, node := range v.nodes {
			nodes = append(nodes, proofcfg.Node{Source: node.Source})
		}
	} else {
		owner := ""
		switch {
		case transition.PreserveStatement != nil:
			owner = transition.PreserveStatement.FunctionOwner
		case transition.Call != nil:
			owner = transition.Call.Site.FunctionOwner
		case transition.PreserveCall != nil:
			owner = transition.PreserveCall.Site.FunctionOwner
		default:
			owner = transition.Witness.FunctionOwner
		}
		function, ok := engine.CurrentSourceFunction(v.authority, owner)
		if !ok || owner == "" || function.CFG.FunctionIdentity != v.functionIdentity {
			return true
		}
		selected = -1
		source := strings.TrimSpace(v.nodes[at].Source)
		for _, line := range function.SourceLines {
			if line.Ambiguous {
				return true
			}
			if !line.Active {
				continue
			}
			text := strings.TrimSpace(line.Source)
			if text == "" || strings.HasPrefix(text, ";") {
				continue
			}
			if text == source {
				if selected >= 0 {
					return true
				}
				selected = len(nodes)
			}
			nodes = append(nodes, proofcfg.Node{Source: line.Source})
		}
		if selected < 0 {
			return true
		}
		options.FunctionAvailability = func(name string) (bool, bool) {
			return v.authority.ResolveFor(v.policy, name, v.syntax)
		}
		options.SourceMethod = func(name string) (bool, bool) {
			available, known := v.authority.ResolveFor(v.policy, name, v.syntax)
			if !known || !available {
				return false, known
			}
			callee, ok := engine.CurrentSourceFunction(v.authority, name)
			if !ok {
				return false, false
			}
			for _, line := range callee.SourceLines {
				if line.Ambiguous {
					return false, false
				}
				if !line.Active {
					continue
				}
				text := trimSyntaxSpace(line.Source, v.syntax)
				if strings.TrimSpace(text) != text || strings.HasPrefix(text, "[[") {
					return false, false
				}
				if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "@") || strings.HasPrefix(text, "[") {
					continue
				}
				command, _ := sourceCommandWithPolicy(text, v.syntax)
				if command == "#FUNCTION" || command == "#FUNCTIONS" {
					return true, true
				}
				if !strings.HasPrefix(text, "#") {
					return false, true
				}
			}
			return false, true
		}
	}
	mayMutate, known := proofcfg.SelectConstructionMayMutate(nodes, selected, options)
	return !known || mayMutate
}
