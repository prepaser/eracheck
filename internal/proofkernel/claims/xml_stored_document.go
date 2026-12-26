package claims

import (
	"slices"
	"strconv"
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
	type query struct {
		position       int
		key            string
		requireRelease bool
	}
	type result struct {
		document string
		known    bool
	}
	cache := make(map[query]result)
	var find func(int, string, bool) (string, bool)
	after := func(position int, key string, requireRelease bool) (string, bool) {
		source := certificate.Nodes[position].Source
		name, args, call := dataTableColumnSourceCallRelaxed(certificate, source)
		if call && len(args) > 0 && (name == "XML_RELEASE" || name == "XML_DOCUMENT") {
			id, literal := xmlStoredKeyLiteral(args[0])
			if !literal {
				return "", false
			}
			switch name {
			case "XML_RELEASE":
				if len(args) != 1 {
					return "", false
				}
				if id == key {
					return "", requireRelease
				}
			case "XML_DOCUMENT":
				if len(args) != 2 {
					return "", false
				}
				doc, ok := dataTableColumnLiteral(args[1])
				if !ok || !xmlproof.ValidLiteralXMLDocument(doc) {
					return "", false
				}
				if id == key {
					if requireRelease {
						return "", false
					}
					_, ok = find(position, key, true)
					return doc, ok
				}
			}
		} else if xmlSourceMayMutateDocument(source, name, call, certificate) {
			if !call || len(args) == 0 {
				return "", false
			}
			id, ok := xmlStoredMutationKey(name, args[0])
			if !ok || id == key && requireRelease {
				return "", false
			}
			doc, ok := find(position, id, false)
			if !ok {
				return "", false
			}
			updated, ok := xmlStoredLiteralMutation(name, args, doc)
			if !ok || id == key {
				return updated, ok
			}
		} else if !lineage.ResourceSourcePreservesFamily(source, "xml", certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Authority, certificate.Profile) {
			return "", false
		}
		return find(position, key, requireRelease)
	}
	find = func(position int, key string, requireRelease bool) (string, bool) {
		if position <= 0 {
			return "", false
		}
		request := query{position, key, requireRelease}
		if prior, ok := cache[request]; ok {
			return prior.document, prior.known
		}
		// An edge back into an unfinished query cannot prove a unique history.
		cache[request] = result{}
		parents := v.predecessors.ListBuilt(position, v.reachable)
		if len(parents) == 0 {
			return "", false
		}
		var document string
		for i, parent := range parents {
			value, known := after(int(parent), key, requireRelease)
			if !known || i > 0 && value != document {
				return "", false
			}
			document = value
		}
		cache[request] = result{document, true}
		return document, true
	}
	document, found := find(at, key, false)
	return document, found && v.certificate.Authority.Valid() && v.certificate.Authority.Catalog() == catalog &&
		(catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

func xmlStoredKeyLiteral(source string) (string, bool) {
	if sourceContainsEvaluatedFormat(source) {
		return "", false
	}
	value, ok := runtimeFactLiteral(source)
	if !ok {
		return "", false
	}
	if value.Kind == StringValue {
		return value.Text, true
	}
	if value.Constant() {
		return strconv.Itoa(value.Min), true
	}
	return "", false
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

func xmlStoredLiteralMutation(name string, args []string, document string) (string, bool) {
	if len(args) < 3 || len(args) > 5 {
		return "", false
	}
	for _, arg := range args {
		if len(sourceCallNamesRaw(arg)) != 0 {
			return "", false
		}
	}
	path, pathKnown := dataTableColumnLiteral(args[1])
	content, contentKnown := dataTableColumnLiteral(args[2])
	if !pathKnown || !contentKnown {
		return "", false
	}
	for _, arg := range args[3:] {
		value, known := runtimeFactLiteral(arg)
		if !known || !value.Constant() {
			return "", false
		}
	}
	if name == "XML_SET_BYNAME" || name == "XML_SET" {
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

func xmlStoredMutationKey(name, source string) (string, bool) {
	switch name {
	case "XML_SET_BYNAME", "XML_ADDNODE_BYNAME":
		return dataTableColumnLiteral(source)
	case "XML_SET", "XML_ADDNODE":
		if sourceContainsEvaluatedFormat(source) {
			return "", false
		}
		value, known := runtimeFactLiteral(source)
		if known && value.Constant() {
			return strconv.Itoa(value.Min), true
		}
	}
	return "", false
}
