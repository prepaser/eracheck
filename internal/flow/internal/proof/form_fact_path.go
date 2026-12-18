package proof

import (
	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type formFactPath struct {
	seen            map[int]bool
	characterWrites []int
	transitions     []lineage.RuntimeFactTransition
}

// Walk from reads to their reaching writes. A compound assignment still needs
// its input. Character element witnesses also depend on the use site.
func (b *formProofBatch) collect(cfg graph.CFGCertificate, at int, name string, value flowvalue.Value) bool {
	v := b.verifier
	if !value.Tracked() || name == "CHARANUM" || v.lineage == nil || len(v.lineage.activeFacts) > 0 {
		return false
	}
	array := strings.HasPrefix(name, flowvalue.AbstractArrayPrefix)
	if array {
		if _, character := v.CharacterDataFactDeclaration(at, name); character {
			return false
		}
	}
	if b.paths == nil {
		b.paths = make(map[string]*formFactPath)
		b.predecessors = lineage.RuntimeFactPredecessors(cfg)
	}
	path := b.paths[name]
	if path == nil {
		path = &formFactPath{seen: make(map[int]bool)}
		b.paths[name] = path
	}
	if v.lineage.activeFacts == nil {
		v.lineage.activeFacts = make(map[string]bool)
	}
	v.lineage.activeFacts[name] = true
	defer delete(v.lineage.activeFacts, name)
	work := []int{at}
	for len(work) > 0 {
		node := work[len(work)-1]
		work = work[:len(work)-1]
		for _, raw := range b.predecessors(node) {
			index := int(raw)
			if index >= len(v.nodes) || path.seen[index] {
				continue
			}
			path.seen[index] = true
			b.size++
			characterWrite := false
			if array {
				if _, _, _, _, ok := v.CharacterDataArrayWrite(index); ok {
					characterWrite = true
					path.characterWrites = append(path.characterWrites, index)
				}
			}
			transition, ok := v.RuntimeFactLineageTransition(index, v.nodes[index], name)
			if ok {
				path.transitions = append(path.transitions, transition)
				// A statement cannot inherit a fact through an unverified call.
				// Stop here before traversing every earlier call for each array element.
				if w := transition.PreserveStatement; w != nil && !w.AbsentOptionalCall && flowir.IsFormCall(v.nodes[index].Command()) && !lineage.VerifyRuntimeStatementPreservationWithCFG(*w, cfg).Certified {
					continue
				}
				if transition.Witness.Kind == lineage.RuntimeFactDirectAssignment && !transition.Witness.Previous.Tracked() {
					continue
				}
			} else if !characterWrite {
				// No predecessor can supply the missing step. The verifier still
				// rejects this path unless it independently excludes the edge.
				continue
			}
			work = append(work, index)
		}
	}
	return true
}
