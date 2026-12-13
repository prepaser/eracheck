package flow

import (
	"github.com/prepaser/eracheck/internal/contracts"
)

type BuiltinKind = contracts.BuiltinKind
type BuiltinReturn = contracts.BuiltinReturn
type BuiltinSupport = contracts.BuiltinSupport
type BuiltinUnsupportedReason = contracts.BuiltinUnsupportedReason
type BuiltinEffect = contracts.BuiltinEffect
type EffectMask = contracts.EffectMask
type BuiltinSemantic = contracts.BuiltinSemantic
type BuiltinContractFamily = contracts.BuiltinContractFamily
type BuiltinArgumentPolicy = contracts.BuiltinArgumentPolicy
type BuiltinEvaluatorFamily = contracts.BuiltinEvaluatorFamily
type BuiltinTransferFamily = contracts.BuiltinTransferFamily
type BuiltinSpec = contracts.BuiltinSpec

const (
	BuiltinCommand                   = contracts.BuiltinCommand
	BuiltinMethod                    = contracts.BuiltinMethod
	BuiltinNumeric                   = contracts.BuiltinNumeric
	BuiltinString                    = contracts.BuiltinString
	BuiltinVoid                      = contracts.BuiltinVoid
	BuiltinModeled                   = contracts.BuiltinModeled
	BuiltinConservative              = contracts.BuiltinConservative
	BuiltinConflict                  = contracts.BuiltinConflict
	BuiltinUnsupportedNone           = contracts.BuiltinUnsupportedNone
	BuiltinNotRegistered             = contracts.BuiltinNotRegistered
	BuiltinRegistrationDisabled      = contracts.BuiltinRegistrationDisabled
	BuiltinDocumentationConflict     = contracts.BuiltinDocumentationConflict
	BuiltinPure                      = contracts.BuiltinPure
	BuiltinEngineRead                = contracts.BuiltinEngineRead
	BuiltinEngineWrite               = contracts.BuiltinEngineWrite
	BuiltinResourceWrite             = contracts.BuiltinResourceWrite
	EffectEngine                     = contracts.EffectEngine
	EffectCharacter                  = contracts.EffectCharacter
	EffectMap                        = contracts.EffectMap
	EffectXML                        = contracts.EffectXML
	EffectDataTable                  = contracts.EffectDataTable
	EffectGraphics                   = contracts.EffectGraphics
	EffectSprite                     = contracts.EffectSprite
	EffectResources                  = contracts.EffectResources
	EffectAll                        = contracts.EffectAll
	BuiltinSemanticNumeric           = contracts.BuiltinSemanticNumeric
	BuiltinSemanticString            = contracts.BuiltinSemanticString
	BuiltinSemanticSymbol            = contracts.BuiltinSemanticSymbol
	BuiltinSemanticResource          = contracts.BuiltinSemanticResource
	BuiltinSemanticGraphics          = contracts.BuiltinSemanticGraphics
	BuiltinContractNone              = contracts.BuiltinContractNone
	BuiltinContractSimple            = contracts.BuiltinContractSimple
	BuiltinContractArray             = contracts.BuiltinContractArray
	BuiltinContractCharacter         = contracts.BuiltinContractCharacter
	BuiltinContractSave              = contracts.BuiltinContractSave
	BuiltinContractFlow              = contracts.BuiltinContractFlow
	BuiltinContractNumeric           = contracts.BuiltinContractNumeric
	BuiltinContractString            = contracts.BuiltinContractString
	BuiltinContractResource          = contracts.BuiltinContractResource
	BuiltinContractGraphics          = contracts.BuiltinContractGraphics
	BuiltinContractSymbol            = contracts.BuiltinContractSymbol
	BuiltinContractStatement         = contracts.BuiltinContractStatement
	BuiltinContractDisplay           = contracts.BuiltinContractDisplay
	BuiltinArgumentsDefault          = contracts.BuiltinArgumentsDefault
	BuiltinArgumentsRaw              = contracts.BuiltinArgumentsRaw
	BuiltinArgumentsEagerPrefix      = contracts.BuiltinArgumentsEagerPrefix
	BuiltinArgumentsDebugOnly        = contracts.BuiltinArgumentsDebugOnly
	BuiltinEvaluatorNone             = contracts.BuiltinEvaluatorNone
	BuiltinEvaluatorNumeric          = contracts.BuiltinEvaluatorNumeric
	BuiltinEvaluatorString           = contracts.BuiltinEvaluatorString
	BuiltinEvaluatorConversion       = contracts.BuiltinEvaluatorConversion
	BuiltinEvaluatorSymbol           = contracts.BuiltinEvaluatorSymbol
	BuiltinTransferNone              = contracts.BuiltinTransferNone
	BuiltinTransferKillFirst         = contracts.BuiltinTransferKillFirst
	BuiltinTransferKillWholeFirst    = contracts.BuiltinTransferKillWholeFirst
	BuiltinTransferResult            = contracts.BuiltinTransferResult
	BuiltinTransferResults           = contracts.BuiltinTransferResults
	BuiltinTransferBothResults       = contracts.BuiltinTransferBothResults
	BuiltinTransferResultOrKillFirst = contracts.BuiltinTransferResultOrKillFirst
	BuiltinTransferSkipDisp          = contracts.BuiltinTransferSkipDisp
	BuiltinTransferArrayCopy         = contracts.BuiltinTransferArrayCopy
	BuiltinTransferSplit             = contracts.BuiltinTransferSplit
	BuiltinTransferHTMLTagSplit      = contracts.BuiltinTransferHTMLTagSplit
	BuiltinTransferVarSet            = contracts.BuiltinTransferVarSet
	BuiltinTransferBits              = contracts.BuiltinTransferBits
	BuiltinTransferSwap              = contracts.BuiltinTransferSwap
	BuiltinTransferBroad             = contracts.BuiltinTransferBroad
	BuiltinTransferMethodResult      = contracts.BuiltinTransferMethodResult
	BuiltinTransferMapGetKeys        = contracts.BuiltinTransferMapGetKeys
)

type BuiltinResourceFamily = contracts.BuiltinResourceFamily
type BuiltinResourceOperation = contracts.BuiltinResourceOperation

const (
	BuiltinResourceNone          = contracts.BuiltinResourceNone
	BuiltinResourceMap           = contracts.BuiltinResourceMap
	BuiltinResourceXML           = contracts.BuiltinResourceXML
	BuiltinResourceDataTable     = contracts.BuiltinResourceDataTable
	BuiltinResourceGraphics      = contracts.BuiltinResourceGraphics
	BuiltinResourceSprite        = contracts.BuiltinResourceSprite
	BuiltinResourceOperationNone = contracts.BuiltinResourceOperationNone
	BuiltinResourceCreate        = contracts.BuiltinResourceCreate
	BuiltinResourceExist         = contracts.BuiltinResourceExist
	BuiltinResourceRelease       = contracts.BuiltinResourceRelease
	BuiltinResourceMapGet        = contracts.BuiltinResourceMapGet
	BuiltinResourceMapHas        = contracts.BuiltinResourceMapHas
	BuiltinResourceMapSet        = contracts.BuiltinResourceMapSet
	BuiltinResourceMapRemove     = contracts.BuiltinResourceMapRemove
	BuiltinResourceMapSize       = contracts.BuiltinResourceMapSize
	BuiltinResourceMapClear      = contracts.BuiltinResourceMapClear
)
