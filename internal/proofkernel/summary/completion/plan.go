package completion

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// Plan contains only detached data; it does not retain the source expression arena.
type Plan struct {
	name       string
	policy     policy.NamePolicy
	sourceHash [sha256.Size]byte
	targets    []string
	kinds      []value.ValueKind
	refs       []bool
	defaults   []string
	optional   []bool
	constants  map[string]int
	bounds     [][3]string
}

// PlanData is the already verified source contract and loop bounds.
type PlanData struct {
	Name       string
	Policy     policy.NamePolicy
	SourceHash [sha256.Size]byte
	Targets    []string
	Kinds      []value.ValueKind
	Refs       []bool
	Defaults   []string
	Optional   []bool
	Constants  map[string]int
	Bounds     [][3]string
}

func newPlan(d PlanData) *Plan {
	p := &Plan{name: strings.Clone(d.Name), policy: d.Policy, sourceHash: d.SourceHash, kinds: append([]value.ValueKind(nil), d.Kinds...), refs: append([]bool(nil), d.Refs...), optional: append([]bool(nil), d.Optional...), constants: make(map[string]int, len(d.Constants)), bounds: make([][3]string, len(d.Bounds))}
	for _, s := range d.Targets {
		p.targets = append(p.targets, strings.Clone(s))
	}
	for _, s := range d.Defaults {
		p.defaults = append(p.defaults, strings.Clone(s))
	}
	for k, v := range d.Constants {
		p.constants[strings.Clone(k)] = v
	}
	for i, b := range d.Bounds {
		for j, s := range b {
			p.bounds[i][j] = strings.Clone(s)
		}
	}
	return p
}

func (p *Plan) Certifies(actuals []value.Value) bool {
	if p == nil || len(actuals) > len(p.targets) || len(p.targets) != len(p.kinds) || len(p.targets) != len(p.refs) || len(p.targets) != len(p.defaults) || len(p.targets) != len(p.optional) {
		return false
	}
	constants := make(map[string]int, len(p.constants)+len(p.targets)*2)
	for k, v := range p.constants {
		constants[k] = v
	}
	for i := range p.targets {
		if p.kinds[i] != value.IntegerValue || p.refs[i] {
			return false
		}
		var n int
		if i < len(actuals) {
			if !actuals[i].Constant() || actuals[i].Kind != value.IntegerValue {
				return false
			}
			n = actuals[i].Min
		} else {
			if !p.optional[i] || strings.TrimSpace(p.defaults[i]) == "" {
				return false
			}
			var ok bool
			n, ok = constant(p.defaults[i], p.constants, p.policy, true)
			if !ok {
				return false
			}
		}
		target := p.targets[i]
		base, _, _ := strings.Cut(target, ":")
		if target == base || target == base+":0" {
			constants[base] = n
		}
		constants[target] = n
	}
	for _, b := range p.bounds {
		start, a := constant(b[0], constants, p.policy, false)
		end, c := constant(b[1], constants, p.policy, false)
		step, d := constant(b[2], constants, p.policy, false)
		_, safe := RangeSafe(start, end, step)
		if !a || !c || !d || !safe {
			return false
		}
	}
	return true
}

func constant(s string, constants map[string]int, names policy.NamePolicy, requireTree bool) (int, bool) {
	a := syntax.NewArena()
	r, ok := syntax.Parse(a, strings.TrimSpace(s), names, policy.SyntaxPolicy{})
	if !ok || requireTree && !constantTree(r, constants, names) {
		return 0, false
	}
	v, state := syntax.EvaluateConstant(r, constants, names)
	return v.Min, state == syntax.ConstantKnown && v.Kind == value.IntegerValue && v.Constant()
}

func constantTree(r syntax.Ref, constants map[string]int, names policy.NamePolicy) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		name, ok := names.Normalize(policy.NameVariables, r.Symbol())
		if !ok {
			return false
		}
		_, ok = constants[name]
		return ok
	case syntax.Unary:
		return constantTree(r.Child(n.Left), constants, names)
	case syntax.Binary:
		return constantTree(r.Child(n.Left), constants, names) && constantTree(r.Child(n.Right), constants, names)
	case syntax.Conditional:
		return constantTree(r.Child(n.Left), constants, names) && constantTree(r.Child(n.Right), constants, names) && constantTree(r.Child(n.Third), constants, names)
	}
	return false
}

func (p *Plan) Digest() [sha256.Size]byte {
	if p == nil {
		return [sha256.Size]byte{}
	}
	h := sha256.New()
	writeString(h, p.name)
	writeString(h, p.policy.Revision())
	_, _ = h.Write(p.sourceHash[:])
	for i, target := range p.targets {
		writeString(h, target)
		if i < len(p.kinds) {
			writeUint(h, uint64(p.kinds[i]))
		}
		if i < len(p.refs) {
			writeUint(h, boolUint(p.refs[i]))
		}
		if i < len(p.defaults) {
			writeString(h, p.defaults[i])
		}
		if i < len(p.optional) {
			writeUint(h, boolUint(p.optional[i]))
		}
	}
	names := make([]string, 0, len(p.constants))
	for name := range p.constants {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		writeString(h, name)
		writeUint(h, uint64(int64(p.constants[name])))
	}
	for _, bounds := range p.bounds {
		for _, s := range bounds {
			writeString(h, s)
		}
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeString(h hash.Hash, s string) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(len(s)))
	_, _ = h.Write(b[:])
	_, _ = h.Write([]byte(s))
}
func writeUint(h hash.Hash, n uint64) {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:8], 8)
	binary.LittleEndian.PutUint64(b[8:], n)
	_, _ = h.Write(b[:])
}
func boolUint(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func (p *Plan) Matches(name string, sourceHash [sha256.Size]byte) bool {
	return p != nil && p.name == name && p.sourceHash == sourceHash
}
