package certificate

import pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

func CertificateHasZeroDivision(certificate Certificate) bool {
	c := KernelProofCertificate(certificate)
	if authority, ok := certificate.SummaryDeclarations.Authority.(*SourceAuthorities); ok && authority != nil && authority.DeclarationCatalog().HasPrivateSnapshot() {
		return pkexpr.HasZeroDivisionWithArraySnapshot(c)
	}
	return pkexpr.HasZeroDivision(c)
}

func certificateNodeArguments(certificate Certificate, node ProofCertificateNode) []uint32 {
	end := int(node.First) + int(node.Count)
	if end > len(certificate.Args) {
		return nil
	}
	return certificate.Args[int(node.First):end]
}
