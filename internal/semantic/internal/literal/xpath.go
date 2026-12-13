package literal

import "github.com/prepaser/eracheck/internal/proofkernel/xmlproof"

func XPathInvalid(xpath string) bool {
	return xmlproof.InvalidXMLXPath(xpath)
}
