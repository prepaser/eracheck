package eval

import (
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type abstractStringProfile uint8

func AddAbstractEngineFact(facts flowvalue.Env, engine string) {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "emuera-em":
		facts[flowvalue.AbstractEmueraEMProfileFact] = flowvalue.Constant(1)
	case "emuera-1824":
		facts[flowvalue.AbstractEmuera1824ProfileFact] = flowvalue.Constant(1)
	}
}

const (
	abstractStringCommon abstractStringProfile = iota
	abstractStringEmueraEM
	abstractStringEmuera1824
)

func abstractStringProfileFor(values flowstate.Reader) abstractStringProfile {
	if values == nil {
		return abstractStringCommon
	}
	if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmueraEMProfileFact)); value.IsConstant() && value.Min == 1 {
		return abstractStringEmueraEM
	}
	if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmuera1824ProfileFact)); value.IsConstant() && value.Min == 1 {
		return abstractStringEmuera1824
	}
	return abstractStringCommon
}

func abstractCaseStableASCII(profile abstractStringProfile, name, text string) bool {
	if profile == abstractStringEmueraEM {
		return true
	}
	if name == "TOUPPER" {
		return !strings.Contains(text, "i")
	}
	return !strings.Contains(text, "I")
}

func abstractSearchStableASCII(profile abstractStringProfile, text string) bool {
	if profile == abstractStringEmueraEM {
		return true
	}
	if !asciiText(text) || strings.ContainsAny(text, "iI") {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] == 0x7f {
			return false
		}
	}
	return true
}
