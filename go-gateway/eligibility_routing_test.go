package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRegionEligibilityErrorDoesNotTripToSOrBlockRouting(t *testing.T) {
	am, _ := setupRound3AccountTestEnv(t)
	now := time.Now()
	const regionErr = "exit status 1: error: Eligibility check failed: Your current account is not eligible for Antigravity, because it is not currently available in your location."

	// 1. Quota sync (/usage) returning regional eligibility error must NOT set tosTripped or authErrorUntil.
	am.RecordQuotaSyncOutcome("acct-b", regionErr)

	accB, ok := am.GetAccount("acct-b")
	if !ok {
		t.Fatal("expected acct-b to exist")
	}
	if blocked, state, reason, _ := am.isAccountHardBlocked("acct-b", now); blocked {
		t.Fatalf("regional eligibility error must not hard-block acct-b, got state=%q reason=%q", state, reason)
	}
	if hv := am.BuildAccountHealthView(accB, true, 0, now); hv.State != "healthy" {
		t.Fatalf("expected acct-b health state=healthy after regional eligibility error, got %+v", hv)
	}

	// 2. RecordAccountOutcome with 503/tos_circuit_breaker or 401/403 carrying the regional eligibility error
	// must NOT trip tosTripped, must NOT set 30m authErrorUntil, and must NOT apply family cooldown.
	am.RecordAccountOutcome("acct-b", "gemini-4-neon", http.StatusServiceUnavailable, "tos_circuit_breaker", "", regionErr)
	am.RecordAccountOutcome("acct-b", "gemini-4-neon", http.StatusServiceUnavailable, "tos_circuit_breaker", "", regionErr)
	am.RecordAccountOutcome("acct-b", "gemini-4-neon", http.StatusUnauthorized, "authentication_error", "", regionErr)
	am.RecordAccountOutcome("acct-b", "gemini-4-neon", http.StatusForbidden, "permission_denied", "", regionErr)

	am.healthMu.RLock()
	stB := am.healthStates["acct-b"]
	am.healthMu.RUnlock()
	if stB != nil {
		if stB.tosTripped {
			t.Fatalf("expected tosTripped=false for regional eligibility error, got reason=%q", stB.tosReason)
		}
		if !stB.authErrorUntil.IsZero() {
			t.Fatalf("expected authErrorUntil=zero for regional eligibility error, got until=%v reason=%q", stB.authErrorUntil, stB.authErrorReason)
		}
		if len(stB.familyCooldowns) != 0 {
			t.Fatalf("expected no family cooldown for regional eligibility error, got %+v", stB.familyCooldowns)
		}
	}

	// 3. Quota stays unknown (exhausted=false, default remFrac=0.5) when /usage cannot read quota.
	exhausted, remFrac, _ := am.evaluateAccountQuota(accB, 0, "gemini-4-neon", now)
	if exhausted || remFrac != 0.5 {
		t.Fatalf("expected unknown quota semantics (exhausted=false, remFrac=0.5), got exhausted=%v remFrac=%v", exhausted, remFrac)
	}

	// 4. Disable primary and acct-c so acct-b is the only enabled candidate; routing MUST still pick acct-b.
	if _, err := am.PerformAccountActionEx(AccountActionRequest{AccountID: "primary", Action: "disable"}); err != nil {
		t.Fatalf("disable primary: %v", err)
	}
	if _, err := am.PerformAccountActionEx(AccountActionRequest{AccountID: "acct-c", Action: "disable"}); err != nil {
		t.Fatalf("disable acct-c: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	pick := am.ResolveTargetAccountEx(req, "gemini-4-neon", ResolveOptions{})
	if pick.DenyErr != nil {
		t.Fatalf("expected acct-b to remain routable after regional eligibility error, got deny=%v", pick.DenyErr)
	}
	if pick.Account.ID != "acct-b" {
		t.Fatalf("expected routing to pick acct-b, got %q", pick.Account.ID)
	}
}

func TestRealToSCircuitBreakerAndAuthErrorsUnchanged(t *testing.T) {
	am, _ := setupRound3AccountTestEnv(t)
	now := time.Now()

	// Real tos_circuit_breaker must still trip st.tosTripped and hard-block the account.
	am.RecordAccountOutcome("acct-b", "gemini-4-neon", http.StatusServiceUnavailable, "tos_circuit_breaker", "", "Antigravity ToS circuit breaker tripped: This service has been disabled in this account")
	blocked, state, _, _ := am.isAccountHardBlocked("acct-b", now)
	if !blocked || state != "tos_tripped" {
		t.Fatalf("expected real tos_circuit_breaker to hard-block as tos_tripped, got blocked=%v state=%q", blocked, state)
	}

	// Non-region ineligibility / ban from /usage must still trip tosTripped.
	am.RecordQuotaSyncOutcome("primary", "exit status 1: Account has been disabled by administrator")
	blockedPrim, statePrim, _, _ := am.isAccountHardBlocked("primary", now)
	if !blockedPrim || statePrim != "tos_tripped" {
		t.Fatalf("expected real /usage ban to hard-block primary as tos_tripped, got blocked=%v state=%q", blockedPrim, statePrim)
	}

	// Real auth error must still set 30m authErrorUntil.
	am.RecordAccountOutcome("acct-c", "gemini-4-neon", http.StatusUnauthorized, "authentication_error", "", "invalid_grant: login required")
	blockedC, stateC, _, _ := am.isAccountHardBlocked("acct-c", now)
	if !blockedC || stateC != "auth_error" {
		t.Fatalf("expected real 401 auth error to hard-block acct-c as auth_error, got blocked=%v state=%q", blockedC, stateC)
	}
}
