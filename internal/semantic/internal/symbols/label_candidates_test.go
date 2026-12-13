package symbols

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLabelCandidatesPreserveCertaintyAndScope(t *testing.T) {
	policy := NewPolicy(model.RuntimeSettings{Engine: "emuera-1824", Loaded: true, IgnoreCase: model.TriEnabled})
	index := New(policy)
	index.AddLabel(model.LabelSymbol{Name: "item", Body: 1})
	index.AddPossibleLabel(model.LabelSymbol{Name: "TARGET", Body: 1})
	index.AddPossibleLabel(model.LabelSymbol{Name: "OTHER", Body: 2})
	for _, test := range []struct {
		body   model.StatementID
		name   string
		status LookupStatus
	}{
		{1, "item", LookupKnown},
		{1, "ITEM", LookupUnknown},
		{1, "İTEM", LookupUnknown},
		{1, "TARGET", LookupUnknown},
		{1, "OTHER", LookupAbsent},
		{2, "TARGET", LookupAbsent},
		{2, "OTHER", LookupUnknown},
	} {
		if _, got := index.LabelStatus(test.body, test.name); got != test.status {
			t.Errorf("LabelStatus(%d, %q) = %v, want %v", test.body, test.name, got, test.status)
		}
	}
	index.AddLabel(model.LabelSymbol{Name: "TARGET", Body: 1})
	if _, got := index.LabelStatus(1, "TARGET"); got != LookupKnown {
		t.Fatalf("definite target after possible target = %v", got)
	}
	index.AddPossibleLabel(model.LabelSymbol{Body: 2})
	if _, got := index.LabelStatus(2, "ANY"); got != LookupUnknown {
		t.Fatalf("opaque possible label = %v", got)
	}
}

func TestUnindexableLabelRemainsPossible(t *testing.T) {
	policy := NewPolicy(model.RuntimeSettings{Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled})
	index := New(policy)
	index.AddLabel(model.LabelSymbol{Name: "Aſ", Body: 1})
	if _, got := index.LabelStatus(1, "AS"); got != LookupUnknown {
		t.Fatalf("ambiguous Unicode alias = %v", got)
	}
	if _, got := index.LabelStatus(1, "Aſ"); got != LookupKnown {
		t.Fatalf("identical Unicode label = %v", got)
	}
}
