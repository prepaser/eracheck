package loop

import (
	"math"
	"sort"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type Context struct {
	mu        sync.Mutex
	catalog   *source.DeclarationCatalog
	gates     map[string]ReturnRegionsGate
	gateKnown map[string]bool
	readOnly  map[callIdentity]bool
}

type callIdentity struct {
	name  string
	arity int
}

func NewContext(catalog *source.DeclarationCatalog) *Context {
	return &Context{catalog: catalog}
}

func (c *Context) Catalog() *source.DeclarationCatalog {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.catalog
}

func (c *Context) Release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.catalog, c.gates, c.gateKnown, c.readOnly = nil, nil, nil, nil
	c.mu.Unlock()
}

func (s *Source) AttachContext(context *Context) bool {
	if s == nil || context == nil || !s.NamePolicy.ForSourceNamesKnown() {
		return false
	}
	catalog := context.Catalog()
	if catalog == nil || !catalog.Usable() || !catalog.Policy().ForSourceNamesKnown() || s.NamePolicy.Revision() != catalog.Policy().Revision() || !catalog.MatchesSource(s.identity, s.headerDigest, s.digest) {
		return false
	}
	digest := catalog.Digest()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.context != nil && s.contextDigest != digest {
		return false
	}
	s.context, s.contextDigest = context, digest
	return true
}

func (s *Source) ProjectReturnRegionGate(name string) (ReturnRegionsGate, bool) {
	if s == nil {
		return ReturnRegionsGate{}, false
	}
	s.mu.Lock()
	context := s.context
	s.mu.Unlock()
	if context == nil {
		return ReturnRegionsGate{}, false
	}
	return context.gate(s, name)
}

func (c *Context) gate(caller *Source, name string) (ReturnRegionsGate, bool) {
	if c == nil || caller == nil || !caller.NamePolicy.ForSourceNamesKnown() {
		return ReturnRegionsGate{}, false
	}
	catalog := c.Catalog()
	if catalog == nil || !catalog.Usable() || !catalog.Policy().ForSourceNamesKnown() || catalog.Policy().Revision() != caller.NamePolicy.Revision() || !catalog.MatchesFileDigest(caller.identity, caller.digest) {
		return ReturnRegionsGate{}, false
	}
	name, ok := catalog.Policy().Normalize(policy.NameFunctions, name)
	if !ok || name == "" {
		return ReturnRegionsGate{}, false
	}
	c.mu.Lock()
	if c.catalog != catalog {
		c.mu.Unlock()
		return ReturnRegionsGate{}, false
	}
	if c.gateKnown[name] {
		gate, found := c.gates[name]
		c.mu.Unlock()
		return gate, found && catalog.Usable() && catalog.MatchesFileDigest(caller.identity, caller.digest)
	}
	c.mu.Unlock()
	snapshot, ok := catalog.InspectFunctionSnapshot(name)
	if !ok || !snapshot.Valid() {
		return ReturnRegionsGate{}, false
	}
	gate := AuthenticateReturnRegions(snapshot)
	valid := gate.ValidForSnapshot(snapshot) && regionsCoverIntegerDomain(gate.Regions())
	if !catalog.MatchesFileDigest(caller.identity, caller.digest) {
		return ReturnRegionsGate{}, false
	}
	if !snapshot.Valid() {
		return ReturnRegionsGate{}, false
	}
	c.mu.Lock()
	if c.catalog != catalog {
		c.mu.Unlock()
		return ReturnRegionsGate{}, false
	}
	if c.gateKnown == nil {
		c.gateKnown = make(map[string]bool)
		c.gates = make(map[string]ReturnRegionsGate)
	}
	c.gateKnown[name] = true
	if valid {
		c.gates[name] = gate
	}
	c.mu.Unlock()
	if !snapshot.Valid() || !catalog.Usable() || !catalog.MatchesFileDigest(caller.identity, caller.digest) {
		return ReturnRegionsGate{}, false
	}
	return gate, valid
}

func regionsCoverIntegerDomain(regions []ReturnRegion) bool {
	if len(regions) == 0 {
		return false
	}
	ordered := append([]ReturnRegion(nil), regions...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Min < ordered[j].Min })
	if ordered[0].Min != math.MinInt || ordered[len(ordered)-1].Max != math.MaxInt {
		return false
	}
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].Max == math.MaxInt || ordered[i].Min != ordered[i-1].Max+1 {
			return false
		}
	}
	return true
}
