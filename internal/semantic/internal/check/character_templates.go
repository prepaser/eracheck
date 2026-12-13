package check

import (
	"fmt"
	"math"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkCharacterTemplateCommand(args []string, command string, at model.Location) {
	if command != "ADDCHARA" && command != "ADDSPCHARA" {
		return
	}
	if command == "ADDSPCHARA" && a.loader.SPCharacters == model.TriDisabled {
		return
	}
	if command == "ADDSPCHARA" && a.loader.SPCharacters == model.TriUnknown {
		return
	}
	for _, argument := range args {
		id, exact := a.integer(argument)
		if !exact || !a.characterTemplateLookupSafe(id, a.loader.SPCharacters != model.TriDisabled) || !a.characterTemplateMissing(id) {
			continue
		}
		a.characterIssue(at, fmt.Sprintf("%s references missing character template %d", command, id))
	}
}

func (a *Checker) characterCommandEffect(args []string, command string) model.RuntimeEffectStatus {
	if len(args) == 0 || omittedArguments(args) {
		return model.RuntimeEffectRejected
	}
	definite := a.loader.CharacterTemplates.DefiniteAll
	possible := a.loader.CharacterTemplates.PossibleAll
	if command == "ADDSPCHARA" {
		switch a.loader.SPCharacters {
		case model.TriDisabled:
			return model.RuntimeEffectRejected
		case model.TriUnknown:
			return model.RuntimeEffectUnknown
		}
	}
	status := model.RuntimeEffectCertified
	for _, argument := range args {
		id, exact := a.integer(argument)
		if !exact || !a.characterTemplateLookupSafe(id, a.loader.SPCharacters != model.TriDisabled) {
			status = model.RuntimeEffectUnknown
			continue
		}
		if definite.Contains(int64(id)) {
			continue
		}
		if a.loader.CharacterTemplates.Complete && !possible.Contains(int64(id)) {
			return model.RuntimeEffectRejected
		}
		status = model.RuntimeEffectUnknown
	}
	return status
}

func (a *Checker) checkCharacterTemplateMethod(ref model.ExpressionReference, name string) {
	spIndex, ok := characterTemplateMethodSPIndex(name)
	if !ok || len(ref.Arguments) == 0 {
		return
	}
	id, exact := methodInteger(ref, 0)
	if !exact {
		return
	}
	sp, known := characterTemplateSPFlag(ref.Arguments, spIndex)
	if !known || sp && a.loader.SPCharacters != model.TriEnabled || !a.characterTemplateLookupSafe(id, true) || !a.characterTemplateMissing(id) {
		return
	}
	a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q references missing character template %d", ref.Target, id))
}

func characterTemplateMethodSPIndex(name string) (int, bool) {
	switch name {
	case "CSVNAME", "CSVCALLNAME", "CSVNICKNAME", "CSVMASTERNAME":
		return 1, true
	case "CSVBASE", "CSVCSTR", "CSVABL", "CSVTALENT", "CSVMARK", "CSVEXP", "CSVRELATION", "CSVJUEL", "CSVEQUIP", "CSVCFLAG":
		return 2, true
	default:
		return 0, false
	}
}

func characterTemplateSPFlag(arguments []model.Argument, index int) (bool, bool) {
	if index >= len(arguments) || model.TrimSyntaxSpace(arguments[index].Source, model.DefaultSyntaxPolicy()) == "" {
		return false, true
	}
	return arguments[index].Integer != 0, arguments[index].IntegerKnown
}

func (a *Checker) characterTemplateMissing(id int) bool {
	if !a.loader.CharacterTemplates.Complete {
		return false
	}
	return !a.loader.CharacterTemplates.PossibleAll.Contains(int64(id))
}

func (a *Checker) characterTemplateLookupSafe(id int, binary bool) bool {
	if a.config.Engine == "emuera-1824" || !binary {
		return true
	}
	ids := a.loader.CharacterTemplates.PossibleAll
	// EM's binary-search comparator narrows the ID difference to Int32.
	return id >= 0 && id <= math.MaxInt32 &&
		(len(ids) == 0 || ids[0] >= 0 && ids[len(ids)-1] <= math.MaxInt32)
}
