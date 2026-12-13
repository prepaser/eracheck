package evidence

import "testing"

func TestFormTargetAuthorizationBindsAllInputs(t *testing.T) {
	input := FormTargetAuthorizationInput{
		SourceSHA256: "0000000000000000000000000000000000000000000000000000000000000001",
		Node:         3, FunctionID: "MAIN", Namespace: 1, Profile: 2,
		FactsSHA256:     "0000000000000000000000000000000000000000000000000000000000000002",
		SummariesSHA256: "0000000000000000000000000000000000000000000000000000000000000003",
	}
	authorization, ok := IssueFormTargetAuthorization(input)
	if !ok || !authorization.Valid() {
		t.Fatal("authorization was not issued")
	}
	if !authorization.Matches(input.SourceSHA256, input.Node, input.FunctionID, input.Namespace, input.Profile, input.FactsSHA256, input.SummariesSHA256) {
		t.Fatal("matching authorization was rejected")
	}
	for _, mutate := range []func(*FormTargetAuthorizationInput){
		func(v *FormTargetAuthorizationInput) { v.SourceSHA256 = digest(9) },
		func(v *FormTargetAuthorizationInput) { v.Node++ },
		func(v *FormTargetAuthorizationInput) { v.FunctionID = "OTHER" },
		func(v *FormTargetAuthorizationInput) { v.Namespace++ },
		func(v *FormTargetAuthorizationInput) { v.Profile++ },
		func(v *FormTargetAuthorizationInput) { v.FactsSHA256 = digest(9) },
		func(v *FormTargetAuthorizationInput) { v.SummariesSHA256 = digest(9) },
	} {
		changed := input
		mutate(&changed)
		if authorization.Matches(changed.SourceSHA256, changed.Node, changed.FunctionID, changed.Namespace, changed.Profile, changed.FactsSHA256, changed.SummariesSHA256) {
			t.Fatalf("changed authorization input was accepted: %+v", changed)
		}
	}
}

func TestFormTargetAuthorizationRejectsMalformedDigest(t *testing.T) {
	if _, ok := IssueFormTargetAuthorization(FormTargetAuthorizationInput{Node: 0}); ok {
		t.Fatal("malformed authorization was issued")
	}
}
