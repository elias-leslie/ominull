package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"ominull/hub/pkg/diagnostics"
)

func (s *Server) checkResponseTrust(ctx context.Context) diagnostics.Result {
	const title = "Default client response keys"
	routes := "Evidence collection and response jobs are off."
	if s.responseEnabled {
		routes = "Evidence collection and response jobs are enabled."
	}
	keys := s.trustKeys(ctx, "default")
	if keys == nil {
		return diag("response_trust", title, diagnostics.Warn, "The hub could not load response keys.", routes, "Check the grant signer before relying on containment.")
	}
	if keys.BundleSig == "" {
		return diag("response_trust", title, diagnostics.Warn, "The current response keys have no valid release signature.", routes, "Sign the default client’s trust bundle with the release signer. Check the agent’s keys in Assets.")
	}
	return diag("response_trust", title, diagnostics.Pass, "The release signature covers the current response keys.", routes, "Confirm that each agent has pinned the keys before relying on containment.")
}

func (s *Server) checkSetupTelemetry(ctx context.Context) diagnostics.Result {
	const title = "Agent traffic"
	failed := func(summary, action string) diagnostics.Result {
		return diag("telemetry", title, diagnostics.Fail, summary, "", action)
	}
	endpoints, err := s.store.ListEndpoints("")
	if err != nil {
		return failed("Could not read the endpoint inventory.", "Check the hub database and run the checks again.")
	}
	credentials, err := s.store.ListDeviceCredentials()
	if err != nil {
		return failed("Could not check device authentication.", "Check the hub database and run the checks again.")
	}
	now := time.Now().UTC()
	active := make(map[string]time.Time)
	for _, c := range credentials {
		if c.RevokedAt == nil && c.LastUsedAt != nil && !c.LastUsedAt.After(now) && now.Sub(*c.LastUsedAt) < endpointOnline {
			active[c.EndpointID] = c.CreatedAt
		}
	}
	pending := failed("Waiting for a native agent to check in with its device credential.", "Run the installer, then check the agent service and its HTTPS connection to the hub.")
	for _, ep := range endpoints {
		since, ok := active[ep.ID]
		if !ok || ep.Status != "online" || strings.HasPrefix(ep.ID, "diagnostic-") ||
			ep.LastSeenAt.Before(since) || ep.LastSeenAt.After(now) || now.Sub(ep.LastSeenAt) >= endpointOnline ||
			provenanceIssue(ep, s.agentVersion) != "" {
			continue
		}
		if ctx.Err() != nil {
			return failed("The traffic check timed out.", "Run the checks again.")
		}
		state, err := s.store.GetAgentCertState(ep.ID)
		if err != nil {
			return failed("Could not read heartbeat evidence.", "Check the hub database and run the checks again.")
		}
		proof := state.HeartbeatProof(ep)
		if proof == "unknown" {
			continue
		}
		identity := "Device credential only"
		if proof == "verified" {
			identity = "Verified client certificate"
		}
		observed, err := s.store.RecentPeerObservation(ctx, ep.TenantID, ep.ID, since, now, feedOnlineWindow)
		if ctx.Err() != nil {
			return failed("The traffic check timed out.", "Run the checks again.")
		}
		if err != nil {
			return failed("Could not read stored traffic.", "Check the hub database and run the checks again.")
		}
		pending = failed("A native agent has checked in. No recent connection with a peer address was found.", "Open a website on that machine, then run the checks again. If traffic stays empty, check the agent’s collectors.")
		pending.Evidence = ep.ID + " · " + identity
		if observed.IsZero() {
			s.trust.mu.Lock()
			seen, ok := s.trust.reports[ep.ID]
			s.trust.mu.Unlock()
			if ok && !seen.at.Before(since) && seen.clockSkew() != 0 {
				pending = diag("telemetry", title, diagnostics.Fail, "The agent and hub clocks disagree. Traffic may fall outside the selected time range.",
					pending.Evidence, "Synchronize both clocks, then generate fresh traffic and verify the next report.")
			} else if ok && !seen.at.Before(since) && seen.isolationClockAhead() {
				pending = diag("telemetry", title, diagnostics.Fail, "The agent reported an isolation timestamp ahead of the hub. Traffic may also be dated in the future.",
					pending.Evidence, "Synchronize both clocks, then generate fresh traffic and verify the next report.")
			}
			continue
		}
		return diag("telemetry", title, diagnostics.Pass, "The hub stored a recent connection from a reporting native agent.",
			fmt.Sprintf("%s · %s · %s", pending.Evidence, ep.InstallType, observed.Format(time.RFC3339)), "")
	}
	return pending
}
