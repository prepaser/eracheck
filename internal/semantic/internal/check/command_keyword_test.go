package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestValidRawKeywordHonorsRuntimeCasePolicy(t *testing.T) {
	exact := model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriDisabled}
	if valid, certain := validRawKeyword("left", exact, "LEFT"); valid || !certain {
		t.Fatalf("exact lowercase keyword = %v, %v", valid, certain)
	}
	if valid, certain := validRawKeyword("BAD", exact, "LEFT"); valid || !certain {
		t.Fatalf("exact invalid keyword = %v, %v", valid, certain)
	}
	unknown := model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriUnknown}
	if valid, certain := validRawKeyword("left", unknown, "LEFT"); !valid || certain {
		t.Fatalf("uncertain fold-only keyword = %v, %v", valid, certain)
	}
	if valid, certain := validRawKeyword("BAD", unknown, "LEFT"); valid || !certain {
		t.Fatalf("uncertain invalid keyword = %v, %v", valid, certain)
	}
	modern := model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled}
	if valid, certain := validBeginKeyword("title", modern); valid || !certain {
		t.Fatalf("modern lowercase BEGIN keyword = %v, %v", valid, certain)
	}
	legacy := model.RuntimeSettings{Engine: "emuera-1824", Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled}
	if valid, certain := validBeginKeyword("title", legacy); !valid || !certain {
		t.Fatalf("legacy folded BEGIN keyword = %v, %v", valid, certain)
	}
}
