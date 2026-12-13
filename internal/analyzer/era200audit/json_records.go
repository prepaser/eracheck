package main

import (
	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/pathencoding"
)

type jsonAuditDiagnostic struct {
	analyzer.Diagnostic
	File         string `json:"file"`
	FileEncoding string `json:"fileEncoding,omitempty"`
}

func jsonAuditResult(result analyzer.Result) any {
	diagnostics := make([]jsonAuditDiagnostic, len(result.Diagnostics))
	for index, diagnostic := range result.Diagnostics {
		file, encoding := pathencoding.Encode(diagnostic.File)
		diagnostics[index] = jsonAuditDiagnostic{Diagnostic: diagnostic, File: file, FileEncoding: encoding}
	}
	return struct {
		analyzer.Result
		Diagnostics []jsonAuditDiagnostic `json:"diagnostics"`
	}{Result: result, Diagnostics: diagnostics}
}

type jsonAuditOrigin struct {
	analyzer.ERA200AuditOrigin
	File         string `json:"file"`
	FileEncoding string `json:"fileEncoding,omitempty"`
}

func jsonAuditRecord(record any) any {
	switch value := record.(type) {
	case analyzer.ERA200AuditRecord:
		file, encoding := pathencoding.Encode(value.File)
		definition, definitionEncoding := pathencoding.Encode(value.Definition)
		helpers, helpersEncoding := pathencoding.Encode(value.HelperEvidence)
		var origins []jsonAuditOrigin
		if value.Origins != nil {
			origins = make([]jsonAuditOrigin, len(value.Origins))
			for index, origin := range value.Origins {
				path, format := pathencoding.Encode(origin.File)
				origins[index] = jsonAuditOrigin{origin, path, format}
			}
		}
		return struct {
			analyzer.ERA200AuditRecord
			File                   string            `json:"file"`
			FileEncoding           string            `json:"fileEncoding,omitempty"`
			Origins                []jsonAuditOrigin `json:"origins"`
			Definition             string            `json:"definition,omitempty"`
			DefinitionEncoding     string            `json:"definitionEncoding,omitempty"`
			HelperEvidence         string            `json:"helperEvidence,omitempty"`
			HelperEvidenceEncoding string            `json:"helperEvidenceEncoding,omitempty"`
		}{value, file, encoding, origins, definition, definitionEncoding, helpers, helpersEncoding}
	case analyzer.SelectorAuditRecord:
		file, encoding := pathencoding.Encode(value.File)
		return struct {
			analyzer.SelectorAuditRecord
			File         string `json:"file"`
			FileEncoding string `json:"fileEncoding,omitempty"`
		}{value, file, encoding}
	case model.SuppressionAuditRecord:
		file, encoding := pathencoding.Encode(value.File)
		identity, identityEncoding := pathencoding.Encode(value.SourceIdentity)
		return struct {
			model.SuppressionAuditRecord
			File                   string `json:"file"`
			FileEncoding           string `json:"fileEncoding,omitempty"`
			SourceIdentity         string `json:"sourceIdentity"`
			SourceIdentityEncoding string `json:"sourceIdentityEncoding,omitempty"`
		}{value, file, encoding, identity, identityEncoding}
	case analyzer.LineageSuppressionAuditRecord:
		file, encoding := pathencoding.Encode(value.File)
		failure, failureEncoding := pathencoding.Encode(value.FailureFile)
		return struct {
			analyzer.LineageSuppressionAuditRecord
			File                string `json:"file"`
			FileEncoding        string `json:"fileEncoding,omitempty"`
			FailureFile         string `json:"failureFile,omitempty"`
			FailureFileEncoding string `json:"failureFileEncoding,omitempty"`
		}{value, file, encoding, failure, failureEncoding}
	case analyzer.ProofOutcomeAuditRecord:
		file, encoding := pathencoding.Encode(value.File)
		return struct {
			analyzer.ProofOutcomeAuditRecord
			File         string `json:"file"`
			FileEncoding string `json:"fileEncoding,omitempty"`
		}{value, file, encoding}
	default:
		return record
	}
}
