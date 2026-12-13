package claims

import (
	"slices"
	"strings"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type XMLStoredDocumentVerifier struct {
	certificate  CFGCertificate
	predecessors proofcfg.PredecessorIndex
	reachable    []bool
}

func XMLStoredDocument(certificate CFGCertificate, at int, owner, key string) (string, bool) {
	return NewXMLStoredDocumentVerifier(certificate, owner).Document(at, key)
}

func NewXMLStoredDocumentVerifier(certificate CFGCertificate, owner string) *XMLStoredDocumentVerifier {
	if certificate.Authority == nil || !certificate.Authority.Valid() || certificate.Profile != EngineEmueraEM ||
		certificate.Authority.Profile() != certificate.Profile || certificate.Authority.PolicyRevision() != certificate.NamePolicy.Revision() ||
		!certificate.Authority.SyntaxMatches(certificate.SyntaxPolicy) {
		return nil
	}
	function, ok := engine.CurrentSourceFunction(certificate.Authority, owner)
	if !ok && certificate.FunctionIdentity != "" {
		function, ok = engine.CurrentSourceEvent(certificate.Authority, owner, certificate.FunctionIdentity)
	}
	if !ok || function.CFG.FunctionIdentity != certificate.FunctionIdentity || len(function.CFG.Nodes) != len(certificate.Nodes) {
		return nil
	}
	for i := range certificate.Nodes {
		if function.CFG.Nodes[i].Source != certificate.Nodes[i].Source {
			return nil
		}
	}
	certificate = runtimeFactConservativeCFG(certificate)
	compiled := Compile(certificate)
	if compiled == nil {
		return nil
	}
	reachable := compiled.Reachable(nil)
	offsets, targets, nonReturning := compiled.CSR()
	var predecessors proofcfg.PredecessorIndex
	predecessors.Build(&proofcfg.Graph{Offsets: offsets, Targets: targets, NonReturning: nonReturning})
	return &XMLStoredDocumentVerifier{certificate: certificate, predecessors: predecessors, reachable: reachable}
}

func (v *XMLStoredDocumentVerifier) Document(at int, key string) (string, bool) {
	if v == nil || !v.certificate.Authority.Valid() || at < 0 || at >= len(v.certificate.Nodes) {
		return "", false
	}
	catalog := v.certificate.Authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return "", false
	}
	certificate := v.certificate
	seen := make(map[int]bool)
	var find func(int, bool) (string, bool)
	find = func(position int, requireRelease bool) (string, bool) {
		if position <= 0 || seen[position] {
			return "", false
		}
		seen[position] = true
		defer delete(seen, position)
		parents := v.predecessors.ListBuilt(position, v.reachable)
		if len(parents) != 1 {
			return "", false
		}
		position = int(parents[0])
		source := certificate.Nodes[position].Source
		name, args, call := dataTableColumnSourceCallRelaxed(certificate, source)
		if call && name == "XML_RELEASE" && len(args) == 1 {
			id, literal := dataTableColumnLiteral(args[0])
			if literal && id == key && requireRelease {
				return "", true
			}
		}
		if call && name == "XML_DOCUMENT" && len(args) == 2 && !requireRelease {
			id, idKnown := dataTableColumnLiteral(args[0])
			doc, docKnown := dataTableColumnLiteral(args[1])
			if idKnown && id == key && docKnown && xmlproof.ValidLiteralXMLDocument(doc) {
				_, released := find(position, true)
				return doc, released
			}
		}
		if xmlSourceMayMutateDocument(source, name, call, certificate) {
			if !requireRelease && call {
				if document, known := find(position, false); known {
					return xmlStoredLiteralMutation(name, args, key, document)
				}
			}
			return "", false
		}
		if call && len(args) > 0 {
			id, literal := dataTableColumnLiteral(args[0])
			if literal && id != key && (name == "XML_RELEASE" && len(args) == 1 || name == "XML_DOCUMENT" && len(args) == 2 && xmlStoredLiteralDocument(args[1])) {
				return find(position, requireRelease)
			}
		}
		if lineage.ResourceSourcePreservesFamily(source, "xml", certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Authority, certificate.Profile) {
			return find(position, requireRelease)
		}
		return "", false
	}
	document, found := find(at, false)
	return document, found && v.certificate.Authority.Valid() && v.certificate.Authority.Catalog() == catalog &&
		(catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

func xmlSourceMayMutateDocument(source, name string, direct bool, certificate CFGCertificate) bool {
	if sourceContainsEvaluatedFormat(source) {
		return true
	}
	mutates := func(name string) bool {
		switch strings.ToUpper(name) {
		case "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
			return true
		}
		return false
	}
	if direct && mutates(name) {
		return true
	}
	return slices.ContainsFunc(syntax.CallNamesRaw(source, certificate.SyntaxPolicy), mutates)
}

func xmlStoredLiteralMutation(name string, args []string, key, document string) (string, bool) {
	if name != "XML_SET_BYNAME" && name != "XML_ADDNODE_BYNAME" || len(args) < 3 || len(args) > 5 {
		return "", false
	}
	for _, arg := range args {
		if len(sourceCallNamesRaw(arg)) != 0 {
			return "", false
		}
	}
	id, idKnown := dataTableColumnLiteral(args[0])
	path, pathKnown := dataTableColumnLiteral(args[1])
	content, contentKnown := dataTableColumnLiteral(args[2])
	if !idKnown || id != key || !pathKnown || !contentKnown {
		return "", false
	}
	for _, arg := range args[3:] {
		value, known := runtimeFactLiteral(arg)
		if !known || !value.Constant() {
			return "", false
		}
	}
	if name == "XML_SET_BYNAME" {
		if len(args) != 5 {
			return "", false
		}
		style, _ := runtimeFactLiteral(args[4])
		if style.Min != 2 {
			return "", false
		}
		return xmlproof.XMLRootInnerMutation(document, path, content, false)
	}
	if len(args) >= 4 {
		method, _ := runtimeFactLiteral(args[3])
		if int32(method.Min) != 0 {
			return "", false
		}
	}
	return xmlproof.XMLRootInnerMutation(document, path, content, true)
}

func xmlStoredLiteralDocument(source string) bool {
	document, known := dataTableColumnLiteral(source)
	return known && xmlproof.ValidLiteralXMLDocument(document)
}
