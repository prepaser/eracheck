package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const formSummaryPlanOwner = "OWNER"

func TestResolvedFormCallsFeedAuthenticatedSummaryPlan(t *testing.T) {
	node, invocation := formSummaryPlanFixture(t, "CALLFORM %TARGET%")
	plan := buildSummaryKernelPlanWithPolicies(
		[]flowcfg.Node{node, {}},
		map[flowir.Location][]flowcall.SummaryInvocation{node.Location(): {invocation}},
		map[string]bool{formSummaryPlanOwner: true, "STOP": true}, false,
		functionPlanPolicies{},
	)
	if len(plan.Cfg.Nodes) != 1 || !plan.Cfg.Nodes[0].DynamicTarget ||
		plan.Cfg.Nodes[0].Target != "STOP" || plan.Cfg.Nodes[0].FormTarget == nil {
		t.Fatalf("summary CFG node = %#v", plan.Cfg.Nodes)
	}

	verified := verifyFormSummaryPlan(t, plan, "STOP")
	if !verified.CallClaims {
		t.Fatalf("verified summary = %#v", verified)
	}
}

func TestSummaryPlanRejectsMutatedFormCertificate(t *testing.T) {
	node, invocation := formSummaryPlanFixture(t, "CALLFORM %TARGET%")
	invocation.FormSeed.Proof.Facts[0].Value = pkvalue.String("OTHER")
	plan := buildSummaryKernelPlanWithPolicies(
		[]flowcfg.Node{node, {}},
		map[flowir.Location][]flowcall.SummaryInvocation{node.Location(): {invocation}},
		map[string]bool{formSummaryPlanOwner: true, "STOP": true}, false,
		functionPlanPolicies{},
	)
	verified := verifyFormSummaryPlan(t, plan, "STOP")
	if verified.CallClaims {
		t.Fatalf("mutated FORM certificate was accepted: %#v", verified)
	}
}

func TestSummaryPlanAuthenticatesAllFormCallVariants(t *testing.T) {
	for _, command := range []string{
		"CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF",
		"TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM",
	} {
		for _, target := range []string{"%TARGET%", "{TARGET}"} {
			t.Run(command+target, func(t *testing.T) {
				node, invocation := formSummaryPlanFixture(t, command+" "+target)
				plan := buildSummaryKernelPlanWithPolicies(
					[]flowcfg.Node{node, {}},
					map[flowir.Location][]flowcall.SummaryInvocation{node.Location(): {invocation}},
					map[string]bool{formSummaryPlanOwner: true, "STOP": true}, false,
					functionPlanPolicies{},
				)
				verified := verifyFormSummaryPlan(t, plan, "STOP")
				if !verified.CallClaims {
					t.Fatalf("summary call %q was not authenticated: %#v", command+" "+target, verified)
				}
			})
		}
	}
}

func verifyFormSummaryPlan(t *testing.T, plan flowcertificate.SummaryKernelPlan, target string) pksummary.SummaryVerification {
	t.Helper()
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: formSummaryPlanOwner, Header: "@" + formSummaryPlanOwner,
		CFG: plan.Cfg, Calls: plan.Calls, ClaimMayReturn: true,
	}}, map[string]*pksummary.SummaryCapability{
		target: formSummaryPlanCapability(t, target),
	})[formSummaryPlanOwner]
	return verified
}
