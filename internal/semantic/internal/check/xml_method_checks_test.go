package check

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLMethodStringChecksCoverXPathAndPayloadLiterals(t *testing.T) {
	tests := []struct {
		name string
		ref  model.ExpressionReference
		want string
	}{
		{"get xpath", stringMethodRef("XML_GET", `"<root/>"`, `"/["`), "XPath"},
		{"get document", stringMethodRef("XML_GET", `"<"`, `"/root"`), "XML document"},
		{"set xpath", stringMethodRef("XML_SET", `"<root/>"`, `"/["`, `"x"`), "XPath"},
		{"add xpath", stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/["`, `"<x/>"`), "XPath"},
		{"remove xpath", stringMethodRef("XML_REMOVENODE", `"<root/>"`, `"/["`), "XPath"},
		{"replace xpath", stringMethodRef("XML_REPLACE", `"<root/>"`, `"/["`, `"<x/>"`), "XPath"},
		{"replace payload", stringMethodRef("XML_REPLACE", `"missing"`, `"["`), "XML document"},
		{"add payload", stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/root"`, `"["`), "XML document"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := &Checker{validationPhase: contracts.ValidationParse}
			analyzer.methodStringChecks(test.ref, test.ref.Target)
			if len(analyzer.result.Candidates) != 1 || analyzer.result.Candidates[0].Code != "ERA178" {
				t.Fatalf("candidates = %#v", analyzer.result.Candidates)
			}
			if got := analyzer.result.Candidates[0].Message; !containsXMLMessage(got, test.want) {
				t.Fatalf("message = %q, want %q", got, test.want)
			}
		})
	}
}

func TestXMLMethodStringChecksRespectPayloadSelection(t *testing.T) {
	for _, source := range []model.ExpressionReference{
		stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/missing"`, `"["`),
		stringMethodRef("XML_ADDNODE_BYNAME", `"missing"`, `"/root"`, `"["`),
		stringMethodRef("XML_REPLACE", `"<"`, `"/["`, `"<node/>"`),
	} {
		analyzer := &Checker{validationPhase: contracts.ValidationExecute}
		analyzer.methodStringChecks(source, source.Target)
		if len(analyzer.result.Candidates) != 0 {
			t.Fatalf("source %#v produced candidates: %#v", source, analyzer.result.Candidates)
		}
	}
	for _, source := range []model.ExpressionReference{
		stringMethodRef("XML_REPLACE", `"<root/>"`, `"/["`, `"["`),
	} {
		analyzer := &Checker{validationPhase: contracts.ValidationParse}
		analyzer.methodStringChecks(source, source.Target)
		if len(analyzer.result.Candidates) != 1 || !containsXMLMessage(analyzer.result.Candidates[0].Message, "XML document") {
			t.Fatalf("source %#v produced candidates: %#v", source, analyzer.result.Candidates)
		}
	}
}

func TestXMLGetRejectsZeroOutputSelector(t *testing.T) {
	ref := stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "0")
	ref.Arguments[2].Integer, ref.Arguments[2].IntegerKnown = 0, true
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 1 || analyzer.result.Candidates[0].Code != "ERA178" {
		t.Fatalf("candidates = %#v", analyzer.result.Candidates)
	}
}

func TestXMLGetDoesNotCertifyComputedZeroSelector(t *testing.T) {
	ref := stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "0 && (1/0)", "1")
	ref.Arguments[2].IntegerKnown = true
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("candidates = %#v", analyzer.result.Candidates)
	}
}

func TestXMLMiddleOmissionsRejectOnlyTrueHoles(t *testing.T) {
	tests := []struct {
		name string
		ref  model.ExpressionReference
		want bool
	}{
		{"get", stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "", "1"), true},
		{"get empty selection", stringMethodRef("XML_GET", `"<root/>"`, `"/root/@a"`, "", "1"), true},
		{"get mismatched attribute root", stringMethodRef("XML_GET", `"<root/>"`, `"/other/@a"`, "", "1"), true},
		{"get nested path", stringMethodRef("XML_GET", `"<root/>"`, `"/root/child/@a"`, "", "1"), true},
		{"get descendant path", stringMethodRef("XML_GET", `"<root/>"`, `"//root/child/@a"`, "", "1"), true},
		{"get relative path", stringMethodRef("XML_GET", `"<root/>"`, `"child/@a"`, "", "1"), true},
		{"get text path", stringMethodRef("XML_GET", `"<root/>"`, `"/root/text()"`, "", "1"), true},
		{"get scalar XPath", stringMethodRef("XML_GET", `"<root/>"`, `"count(/root)"`, "", "1"), true},
		{"get by name", stringMethodRef("XML_GET_BYNAME", `"db"`, `"/other/@a"`, "", "1"), true},
		{"get missing document", stringMethodRef("XML_GET", "", `"/root"`, "", "1"), false},
		{"get effectful document", stringMethodRef("XML_GET", "TOSTR(++USER_X)", `"/root"`, "", "1"), false},
		{"get faulting style", stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "", "1/0"), false},
		{"get unknown style", stringMethodRef("XML_GET", `"<root/>"`, `"/root/@a"`, "", "USER_X"), false},
		{"get unknown XPath", stringMethodRef("XML_GET", `"<root/>"`, "USER_PATH", "", "1"), false},
		{"get computed XPath", stringMethodRef("XML_GET", `"<root/>"`, `0 ? TOSTR(1/0) # "/root"`, "", "1"), false},
		{"get omitted style and output", stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "", ""), true},
		{"get omitted style", stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "1", ""), true},
		{"set", stringMethodRef("XML_SET", `"<root/>"`, `"/root"`, `"x"`, "", "1"), true},
		{"add-node", stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/root"`, `"<x/>"`, "", "1"), true},
		{"trailing get", stringMethodRef("XML_GET", `"<root/>"`, `"/root"`), false},
		{"trailing set", stringMethodRef("XML_SET", `"<root/>"`, `"/root"`, "x"), false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := &Checker{validationPhase: contracts.ValidationParse}
			analyzer.methodStringChecks(test.ref, test.ref.Target)
			if got := len(analyzer.result.Candidates) != 0; got != test.want {
				t.Fatalf("candidates = %#v, want diagnostic=%v", analyzer.result.Candidates, test.want)
			}
		})
	}
}

func TestXMLGetInvalidXPathPrecedesOutputContractChecks(t *testing.T) {
	for _, ref := range []model.ExpressionReference{
		stringMethodRef("XML_GET", `"<root/>"`, `"[/"`, "", ""),
		stringMethodRef("XML_GET", `"<root/>"`, `"[/"`, "0"),
	} {
		if ref.Arguments[2].Source == "0" {
			ref.Arguments[2].Integer, ref.Arguments[2].IntegerKnown = 0, true
		}
		analyzer := &Checker{validationPhase: contracts.ValidationParse}
		analyzer.methodStringChecks(ref, ref.Target)
		if len(analyzer.result.Candidates) != 1 || !containsXMLMessage(analyzer.result.Candidates[0].Message, "XPath") {
			t.Fatalf("candidates = %#v", analyzer.result.Candidates)
		}
	}
}

func TestXMLGetOmittedStylePrecedesOmittedOutput(t *testing.T) {
	ref := stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "", "")
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 1 || !strings.Contains(analyzer.result.Candidates[0].Message, "argument 4") {
		t.Fatalf("candidates = %#v", analyzer.result.Candidates)
	}
}

func TestXMLGetOmittedStylePrecedesZeroSelector(t *testing.T) {
	ref := stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "0", "")
	ref.Arguments[2].IntegerKnown = true
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 1 || !strings.Contains(analyzer.result.Candidates[0].Message, "argument 4") {
		t.Fatalf("candidates = %#v", analyzer.result.Candidates)
	}
}

func TestXMLGetRetainedLastOmissionDoesNotRequireLaterArgument(t *testing.T) {
	ref := stringMethodRef("XML_GET", `"<root/>"`, `"/root"`, "")
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 1 || strings.Contains(analyzer.result.Candidates[0].Message, "before a later argument") {
		t.Fatalf("candidates = %#v", analyzer.result.Candidates)
	}
}

func TestXMLAddNodeSetAllNilRequiresSelectedNodes(t *testing.T) {
	ref := stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/missing"`, `"<x/>"`, "1", "")
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 0 || len(analyzer.result.RuntimeChecks) != 0 {
		t.Fatalf("unread doSetAll nil produced diagnostics: candidates=%#v checks=%#v", analyzer.result.Candidates, analyzer.result.RuntimeChecks)
	}
}

func TestXMLAddAttributeMethodNilIsReadBeforeDocumentLookup(t *testing.T) {
	ref := stringMethodRef("XML_ADDATTRIBUTE_BYNAME", `"missing"`, `"/root"`, `"name"`, `"value"`, "", "1")
	analyzer := &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(ref, ref.Target)
	if len(analyzer.result.Candidates) != 1 || !containsXMLMessage(analyzer.result.Candidates[0].Message, "argument 5") {
		t.Fatalf("candidates = %#v", analyzer.result.Candidates)
	}
}

func TestXMLAddAttributeMethodNilIsEagerDespiteSelection(t *testing.T) {
	for _, ref := range []model.ExpressionReference{
		stringMethodRef("XML_ADDATTRIBUTE", `"<root/>"`, `"[/"`, `"name"`, `"value"`, "", "1"),
		stringMethodRef("XML_ADDATTRIBUTE", `"<root/>"`, `"/missing"`, `"name"`, `"value"`, "", "1"),
	} {
		analyzer := &Checker{validationPhase: contracts.ValidationParse}
		analyzer.methodStringChecks(ref, ref.Target)
		found := false
		for _, candidate := range analyzer.result.Candidates {
			found = found || containsXMLMessage(candidate.Message, "argument 5")
		}
		if !found {
			t.Fatalf("eager method nil was not reported for %s: %#v", ref.Arguments[1].Source, analyzer.result)
		}
	}
}

func TestXMLSelectedNodeRetainedNilChecks(t *testing.T) {
	tests := []struct {
		name string
		ref  model.ExpressionReference
	}{
		{"replace", stringMethodRef("XML_REPLACE", `"<root/>"`, `"/root"`, `"<x/>"`, "", "0")},
		{"remove node", stringMethodRef("XML_REMOVENODE", `"<root/>"`, `"/root"`, "", "0")},
		{"remove attribute", stringMethodRef("XML_REMOVEATTRIBUTE", `"<root a='v'/>"`, `"/root/@a"`, "", "0")},
		{"add attribute value", stringMethodRef("XML_ADDATTRIBUTE", `"<root/>"`, `"/root"`, `"name"`, "", "0")},
		{"add node set all", stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/root"`, `"<x/>"`, "0", "")},
		{"add attribute set all", stringMethodRef("XML_ADDATTRIBUTE", `"<root/>"`, `"/root"`, `"name"`, `"value"`, "0", "")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := &Checker{validationPhase: contracts.ValidationParse}
			analyzer.methodStringChecks(test.ref, test.ref.Target)
			if len(analyzer.result.Candidates) != 1 || !strings.Contains(analyzer.result.Candidates[0].Message, "cannot be omitted") {
				t.Fatalf("selected retained nil was not reported: %#v", analyzer.result)
			}
		})
	}
}

func TestXMLSelectedNodeRetainedNilChecksRespectMissingSelection(t *testing.T) {
	for _, ref := range []model.ExpressionReference{
		stringMethodRef("XML_REPLACE", `"<root/>"`, `"/missing"`, `"<x/>"`, "", "0"),
		stringMethodRef("XML_REMOVENODE", `"<root/>"`, `"/missing"`, "", "0"),
		stringMethodRef("XML_REMOVEATTRIBUTE", `"<root a='v'/>"`, `"/root/@missing"`, "", "0"),
		stringMethodRef("XML_ADDATTRIBUTE", `"<root/>"`, `"/missing"`, `"name"`, "", "0"),
		stringMethodRef("XML_ADDNODE", `"<root/>"`, `"/missing"`, `"<x/>"`, "0", ""),
		stringMethodRef("XML_ADDATTRIBUTE", `"<root/>"`, `"/missing"`, `"name"`, `"value"`, "0", ""),
	} {
		analyzer := &Checker{validationPhase: contracts.ValidationParse}
		analyzer.methodStringChecks(ref, ref.Target)
		if len(analyzer.result.Candidates) != 0 || len(analyzer.result.RuntimeChecks) != 0 {
			t.Fatalf("missing selection retained nil was reported for %s: %#v", ref.Target, analyzer.result)
		}
	}
}

func containsXMLMessage(message, part string) bool {
	return strings.Contains(message, part)
}
