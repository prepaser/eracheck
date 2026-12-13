package check

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

type characterTemplateHost struct{}

func (characterTemplateHost) Argument(string, string) model.Argument { return model.Argument{} }

func (characterTemplateHost) Integer(_, source string) (int, bool) {
	value, err := strconv.Atoi(source)
	return value, err == nil
}

func (characterTemplateHost) ConstantString(string, string) (string, bool) { return "", false }

func (characterTemplateHost) Variable(string, string) VariableInfo {
	return VariableInfo{Status: LookupAbsent}
}

func (characterTemplateHost) Function(string) (model.FunctionSymbol, bool) {
	return model.FunctionSymbol{}, false
}

func TestCharacterTemplateMissingRequiresCompleteCatalog(t *testing.T) {
	analyzer := Checker{loader: model.LoaderFacts{CharacterTemplates: model.CharacterTemplateFacts{Complete: false}}}
	if analyzer.characterTemplateMissing(2) {
		t.Fatal("incomplete catalog proved template absence")
	}
}

func TestCharacterTemplateLookupNarrowing(t *testing.T) {
	for _, test := range []struct {
		name    string
		engine  string
		sp      model.TriState
		catalog model.TemplateIDs
		id      int
		missing bool
	}{
		{"em query alias", "emuera-em", model.TriEnabled, model.TemplateIDs{0}, 1 << 32, false},
		{"common query alias", "common", model.TriEnabled, model.TemplateIDs{0}, 1 << 32, false},
		{"em catalog alias", "emuera-em", model.TriEnabled, model.TemplateIDs{1 << 32}, 0, false},
		{"legacy exact lookup", "emuera-1824", model.TriEnabled, model.TemplateIDs{0}, 1 << 32, true},
		{"em linear lookup", "emuera-em", model.TriDisabled, model.TemplateIDs{0}, 1 << 32, true},
		{"em safe absence", "emuera-em", model.TriEnabled, model.TemplateIDs{0}, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := Checker{
				config: model.Config{Engine: test.engine},
				loader: model.LoaderFacts{
					SPCharacters: test.sp,
					CharacterTemplates: model.CharacterTemplateFacts{
						DefiniteAll: test.catalog, PossibleAll: test.catalog, Complete: true,
					},
				},
				host: characterTemplateHost{},
			}
			argument := strconv.Itoa(test.id)
			a.checkCharacterTemplateCommand([]string{argument}, "ADDCHARA", model.Location{})
			if got := len(a.result.Candidates) != 0; got != test.missing {
				t.Fatalf("missing = %v, want %v", got, test.missing)
			}
			want := model.RuntimeEffectUnknown
			if test.missing {
				want = model.RuntimeEffectRejected
			}
			if got := a.characterCommandEffect([]string{argument}, "ADDCHARA"); got != want {
				t.Fatalf("effect = %v, want %v", got, want)
			}
			if test.sp == model.TriDisabled && test.engine != "emuera-1824" && a.characterTemplateLookupSafe(test.id, true) {
				t.Fatal("CSV lookup inherited ADDCHARA's linear-search guarantee")
			}
		})
	}
}
