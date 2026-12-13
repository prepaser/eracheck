package analyzer

import "testing"

func TestRuntimeLiteralContractsAcceptValidXMLAndRegex(t *testing.T) {
	for _, source := range []string{
		`XML_DOCUMENT 1, "<r><child><a/></child></r>"
XML_SET 1, "/r[child/*]", "updated", 0, 1`,
		`XML_DOCUMENT 1, "<r><foo-/></r>"
XML_SET 1, "/r[foo-]", "updated", 0, 1`,
		`XML_RELEASE 1
XML_DOCUMENT 1, "<!DOCTYPE r [<!ENTITY α 'ok'>]><r>&α;</r>"`,
		`PRINTV STRCOUNT("x", "\\p{IsArrows}"), STRCOUNT("x", "\\p{IsGreekandCoptic}")`,
	} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: "@MAIN\n" + source + "\nRETURN\n"}, Options{Engine: "emuera-em"})
		if result.Errors != 0 {
			t.Fatalf("valid literal contract rejected: %s\n%+v", source, result.Diagnostics)
		}
	}
}
