package source

import "slices"

import pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"

// ExistCSVCapability is an opaque, source-authenticated view of the
// character-template catalog. The catalog is parsed only when this capability
// is issued; queries use the retained sorted ID sets.
type ExistCSVCapability struct {
	data *existCSVCapabilityData
}

type existCSVCapabilityData struct {
	issued         bool
	complete       bool
	emSearchSafe   bool
	spCharacters   CharacterSPMode
	definiteAll    []int64
	possibleAll    []int64
	definiteNormal []int64
	possibleNormal []int64
	definiteSP     []int64
	possibleSP     []int64
}

// IssueExistCSVCapability authenticates and compiles one immutable catalog.
// An incomplete catalog with authenticated sources is retained but can only
// answer unknown; a missing catalog cannot issue a capability.
func IssueExistCSVCapability(catalog CharacterCatalog) (ExistCSVCapability, bool) {
	authenticated, ok := authenticateCharacterCatalog(catalog)
	if !ok {
		return ExistCSVCapability{}, false
	}
	data := &existCSVCapabilityData{
		issued:         true,
		complete:       catalog.Complete,
		emSearchSafe:   true,
		spCharacters:   catalog.SPCharacters,
		definiteAll:    sortedCharacterIDs(unionCharacterIDs(authenticated.normal, authenticated.sp)),
		possibleAll:    sortedCharacterIDs(unionCharacterIDs(authenticated.possibleNormal, authenticated.possibleSP)),
		definiteNormal: sortedCharacterIDs(authenticated.normal),
		possibleNormal: sortedCharacterIDs(authenticated.possibleNormal),
		definiteSP:     sortedCharacterIDs(authenticated.sp),
		possibleSP:     sortedCharacterIDs(authenticated.possibleSP),
	}
	for _, id := range data.possibleAll {
		if !existCSVEMSearchID(id) {
			data.emSearchSafe = false
			break
		}
	}
	return ExistCSVCapability{data: data}, true
}

// Query returns an exact EXISTCSV result only when the selected runtime
// semantics agree and the catalog can prove the result. A false result means
// unknown, not absence.
func (c ExistCSVCapability) Query(profile pkvalue.EngineProfile, id int64, isSP bool) (pkvalue.Value, bool) {
	if !c.valid() || !c.data.complete || c.data.spCharacters == CharacterSPUnknown {
		return pkvalue.Unknown(), false
	}
	switch profile {
	case pkvalue.EngineEmueraEM, pkvalue.EngineEmuera1824:
		return c.data.queryRuntime(profile, id, isSP)
	case pkvalue.EngineCommon:
		left, leftOK := c.data.queryRuntime(pkvalue.EngineEmueraEM, id, isSP)
		right, rightOK := c.data.queryRuntime(pkvalue.EngineEmuera1824, id, isSP)
		if leftOK && rightOK && left == right {
			return left, true
		}
	}
	return pkvalue.Unknown(), false
}

func (c *existCSVCapabilityData) queryRuntime(profile pkvalue.EngineProfile, id int64, isSP bool) (pkvalue.Value, bool) {
	if isSP && c.spCharacters != CharacterSPEnabled {
		return pkvalue.Unknown(), false
	}
	if profile == pkvalue.EngineEmueraEM {
		if !c.emSearchSafe || !existCSVEMSearchID(id) {
			return pkvalue.Unknown(), false
		}
		return queryCharacterIDs(c.definiteAll, c.possibleAll, id, c.complete)
	}
	if c.spCharacters == CharacterSPEnabled {
		if isSP {
			return queryCharacterIDs(c.definiteSP, c.possibleSP, id, c.complete)
		}
		return queryCharacterIDs(c.definiteNormal, c.possibleNormal, id, c.complete)
	}
	return queryCharacterIDs(c.definiteAll, c.possibleAll, id, c.complete)
}

const existCSVEMMaxID int64 = 1<<31 - 1

func existCSVEMSearchID(id int64) bool {
	return id >= 0 && id <= existCSVEMMaxID
}

func ExistCSVEMSearchID(id int64) bool { return existCSVEMSearchID(id) }

func queryCharacterIDs(definite, possible []int64, id int64, complete bool) (pkvalue.Value, bool) {
	if _, found := slices.BinarySearch(definite, id); found {
		return pkvalue.Constant(1), true
	}
	if complete {
		if _, found := slices.BinarySearch(possible, id); !found {
			return pkvalue.Constant(0), true
		}
	}
	return pkvalue.Unknown(), false
}

func QueryCharacterIDs(definite, possible []int64, id int64, complete bool) (pkvalue.Value, bool) {
	return queryCharacterIDs(definite, possible, id, complete)
}

func unionCharacterIDs(left, right map[int64]bool) map[int64]bool {
	union := make(map[int64]bool, len(left)+len(right))
	for id := range left {
		union[id] = true
	}
	for id := range right {
		union[id] = true
	}
	return union
}

func sortedCharacterIDs(values map[int64]bool) []int64 {
	ids := make([]int64, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (c ExistCSVCapability) valid() bool {
	return c.data != nil && c.data.issued
}

func (c ExistCSVCapability) Valid() bool { return c.valid() }
