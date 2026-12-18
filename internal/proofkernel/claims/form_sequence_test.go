package claims

import (
	"strings"
	"testing"
)

func TestFormSequenceRequiresProvenPreservation(t *testing.T) {
	for _, tc := range []struct {
		name, first, between string
		closed, want         bool
	}{
		{"absent", "MISSING", "", true, true},
		{"plain output", "MISSING", "PRINTL Ready", true, true},
		{"formatted read", "MISSING", "PRINTFORM {USER_I}", true, true},
		{"read-only branch", "MISSING", "IF FLAG:0\nPRINTL Ready\nENDIF", true, true},
		{"conditional write", "MISSING", "IF FLAG:0\nUSER_S:0 '= \"OTHER\"\nENDIF", true, false},
		{"skipped assignment", "MISSING", "USER_S:0 '= \"OTHER\"\nIF FLAG:0\nUSER_S:0 '= \"OLD\"\nENDIF", true, false},
		{"unrelated write", "MISSING", "USER_I+=1", true, true},
		{"same element update", "MISSING", `USER_S:0 += "X"`, true, false},
		{"sibling update", "MISSING", `USER_S:1 += "X"`, true, true},
		{"formatted mutation", "MISSING", "PRINTFORM {++USER_I}", true, false},
		{"unknown effects", "MISSING", "CALL OTHER", true, false},
		{"open", "MISSING", "", false, false},
		{"uncertified callee", "OTHER", "", true, false},
		{"overwrite", "MISSING", `USER_S '= "OTHER"`, true, false},
		{"unknown index", "MISSING", `USER_S:ARG '= "OTHER"`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{"@MAIN(ARG)", "#DIM USER_I", "#DIMS USER_S, 2", `USER_S:0 '= "OLD"`, `USER_S:1 '= "` + tc.first + `"`, "TRYCALLFORM %USER_S:1%"}
			if tc.between != "" {
				lines = append(lines, strings.Split(tc.between, "\n")...)
			}
			cfg := formAliasCFG(t, append(lines, "CALLFORM %USER_S%", "RETURN", "@OTHER", "RETURN"))
			cfg.ClosedProfile = tc.closed
			var calls []FormCallInput
			for i, node := range cfg.Nodes {
				var name, target string
				switch node.Source {
				case "TRYCALLFORM %USER_S:1%":
					name, target = "$ARRAY:USER_S:1", tc.first
				case "CALLFORM %USER_S%":
					name, target = "USER_S", "OLD"
				default:
					continue
				}
				calls = append(calls, FormCallInput{Node: i, Target: target, Facts: []FormFact{{Name: name, Value: String(target), Auth: "test", Present: true}}})
			}
			proofs := IssueFormCallSequence(cfg, calls)
			if len(proofs) != 2 || proofs[0] == nil || (proofs[1] != nil) != tc.want {
				t.Fatalf("unexpected call proofs %v", proofs)
			}
		})
	}
}
