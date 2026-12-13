package report

type AnalysisBackend uint8

const (
	AnalysisBackendMap AnalysisBackend = iota
	AnalysisBackendFact
	AnalysisBackendFactMaterialized
	AnalysisBackendOverlay
	AnalysisBackendSmall
)

type FactNativeFallback uint8

const (
	FactFallbackNone                FactNativeFallback = 0
	FactFallbackUnresolvedSource    FactNativeFallback = 1 << 0
	FactFallbackUnresolvedTarget    FactNativeFallback = 1 << 1
	FactFallbackUnknownAlias        FactNativeFallback = 1 << 2
	FactFallbackConservativeBuiltin FactNativeFallback = 1 << 3
	FactFallbackReferenceConflict   FactNativeFallback = 1 << 4
)

type ProofClaimKind uint8

const (
	ProofCondition ProofClaimKind = iota
	ProofUnreachable
	ProofLiteralDisabled
	ProofConstDisabled
	ProofGateDisabled
	ProofGateCondition
	ProofZeroDivisor
	ProofOutOfBounds
	ProofRangeOutOfBounds
	ProofCharacterFailure
	ProofNamedRangeFailure
	ProofRuntimeFailure
	ProofClaimKindCount
)

type ProofSuppression uint8

const (
	ProofSuppressedVerification ProofSuppression = iota
	ProofSuppressionCount
)

type ProofPreClaimSuppression uint8

const (
	ProofPreClaimLineage ProofPreClaimSuppression = iota
	ProofPreClaimDuplicate
	ProofPreClaimCertifiedSafe
	ProofPreClaimNonUniqueFailure
	ProofPreClaimUnpublishedFailure
	ProofPreClaimProjection
	ProofPreClaimSuppressionCount
)

type ProofLineageSuppressionReason uint8

const (
	ProofLineageUnsupportedDependency ProofLineageSuppressionReason = iota
	ProofLineageMissingFact
	ProofLineageNamedReadUnverified
	ProofLineageResourceOriginUnverified
	ProofLineageMutableOriginUnverified
	ProofLineageUncertainAliasEffectControl
	ProofLineageSuppressionReasonCount
)
