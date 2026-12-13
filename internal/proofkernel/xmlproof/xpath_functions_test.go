package xmlproof

import "testing"

func TestXPathFunctionAndNodeSetAdmission(t *testing.T) {
	for _, test := range []struct {
		path    string
		invalid bool
	}{
		{`/r/x[contains()]`, true},
		{`/r/x[substring('a')]`, true},
		{`/r/x[true(1)]`, true},
		{`/r/x[unknown()]`, true},
		{`/r/x[count(1)]`, true},
		{`/r/x[sum(concat('a','b'))]`, true},
		{`/r/x[processing-instruction(1)]`, true},
		{`/r/x[(1,2)]`, true},
		{`/r/x[()]`, true},
		{`/r/x[1]y`, true},
		{`count(/r/x)`, true},
		{`/r/child::node()`, false},
		{`/r/x[count(child::*) > 0]`, false},
		{`/r/processing-instruction('x')`, false},
		{`/r/x[position ()=1]`, false},
		{`/r/x[@a and (1=1)]`, false},
		{`/r/x[concat('a','b')='ab']`, false},
		{`/r/x[contains(@a,'(')]`, false},
		{`/r/x[ns:unknown()]`, false},
	} {
		if got := InvalidXMLXPath(test.path); got != test.invalid {
			t.Errorf("%q invalid=%v, want %v", test.path, got, test.invalid)
		}
	}
}

func TestXMLRootInnerMutation(t *testing.T) {
	for _, test := range []struct {
		document, path, content, want string
		appendChild, known            bool
	}{
		{`<r><old/></r>`, `/r`, `<new/>`, `<r><new/></r>`, false, true},
		{`<r/>`, `/r`, `<new/>`, `<r><new/></r>`, false, true},
		{`<r><old/></r>`, `/r`, `<new/>`, `<r><old/><new/></r>`, true, true},
		{`<r><old/></r>`, `/r/old`, `<new/>`, ``, false, false},
		{`<r/>`, `/r`, `<new>`, ``, false, false},
		{`<r xmlns="urn:x"/>`, `/r`, `<new/>`, ``, true, false},
	} {
		got, known := XMLRootInnerMutation(test.document, test.path, test.content, test.appendChild)
		if known != test.known || got != test.want {
			t.Errorf("%q %q: got %q, %v; want %q, %v", test.document, test.path, got, known, test.want, test.known)
		}
	}
}
