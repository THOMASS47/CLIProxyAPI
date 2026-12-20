package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	defaultCodexWhamUsageURL  = "https://chatgpt.com/backend-api/wham/usage"
	codexQuotaFreshnessWindow = 2 * time.Minute
	codexQuotaProbeCooldown   = 60 * time.Second
	codexQuotaProbeTimeout    = 5 * time.Second
	codexQuotaProbeMaxBytes   = 1 << 20 // 1 MiB
)

var t3ProviderInstanceIDPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

type t3CodeUsageQuotaResponse struct {
	Version  int                       `json:"version"`
	Accounts []t3CodeUsageQuotaAccount `json:"accounts"`
}

type t3CodeUsageQuotaAccount struct {
	ID                 string                   `json:"id"`
	Label              string                   `json:"label"`
	ProviderInstanceID string                   `json:"providerInstanceId,omitempty"`
	Windows            []t3CodeUsageQuotaWindow `json:"windows"`
}

type t3CodeUsageQuotaWindow struct {
	ID          string  `json:"id"`
	Kind        string  `json:"kind"`
	Label       string  `json:"label"`
	UsedPercent float64 `json:"usedPercent"`
	ResetsAt    string  `json:"resetsAt,omitempty"`
}

type codexWhamUsagePayload struct {
	PlanType  string `json:"plan_type"`
	RateLimit *struct {
		Allowed         *bool                    `json:"allowed"`
		LimitReached    *bool                    `json:"limit_reached"`
		PrimaryWindow   *codexWhamUsageWindowDTO `json:"primary_window"`
		SecondaryWindow *codexWhamUsageWindowDTO `json:"secondary_window"`
	} `json:"rate_limit"`
}

type codexWhamUsageWindowDTO struct {
	UsedPercent        *float64 `json:"used_percent"`
	LimitWindowSeconds *int64   `json:"limit_window_seconds"`
	ResetAfterSeconds  *int64   `json:"reset_after_seconds"`
	ResetAt            *int64   `json:"reset_at"`
}

// t3CodeUsageQuotaHandler serves a T3 Code HTTP quota source payload (version 1)
// scoped to the authenticated client API key. If the key has Codex usage ceilings
// configured, reported percentages are scaled relative to those ceilings so 100%
// used (0% remaining) matches the cutoff enforced by CLIProxyAPI.
func (s *Server) t3CodeUsageQuotaHandler(c *gin.Context) {
	now := time.Now().UTC()
	fiveHourCeiling, weeklyCeiling := codexCeilingsFromGinContext(c)
	providerInstanceID := validT3ProviderInstanceID(c)

	accounts := make([]t3CodeUsageQuotaAccount, 0)
	if s != nil && s.handlers != nil && s.handlers.AuthManager != nil {
		codexAuths := activeCodexAuths(s.handlers.AuthManager.List())
		for i, auth := range codexAuths {
			quota := s.resolveCodexQuotaForUsageEndpoint(c.Request.Context(), auth, now)
			windows := buildT3CodexQuotaWindows(quota, fiveHourCeiling, weeklyCeiling, now)
			if len(windows) == 0 {
				continue
			}

			accountID := "codex"
			accountLabel := "Codex"
			if len(codexAuths) > 1 {
				accountID = fmt.Sprintf("codex-%d", i+1)
				accountLabel = fmt.Sprintf("Codex %d", i+1)
			}
			accounts = append(accounts, t3CodeUsageQuotaAccount{
				ID:                 accountID,
				Label:              accountLabel,
				ProviderInstanceID: providerInstanceID,
				Windows:            windows,
			})
		}
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, t3CodeUsageQuotaResponse{
		Version:  1,
		Accounts: accounts,
	})
}

func activeCodexAuths(all []*coreauth.Auth) []*coreauth.Auth {
	out := make([]*coreauth.Auth, 0, len(all))
	for _, a := range all {
		if a == nil || a.Disabled {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(a.Provider), "codex") {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func validT3ProviderInstanceID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	raw := strings.TrimSpace(c.Query("providerInstanceId"))
	if raw == "" {
		raw = strings.TrimSpace(c.Query("provider_instance_id"))
	}
	if !t3ProviderInstanceIDPattern.MatchString(raw) {
		return ""
	}
	return raw
}

func codexCeilingsFromGinContext(c *gin.Context) (fiveHour, weekly float64) {
	if c == nil {
		return 0, 0
	}
	raw, ok := c.Get("accessMetadata")
	if !ok || raw == nil {
		return 0, 0
	}
	meta, ok := raw.(map[string]string)
	if !ok {
		return 0, 0
	}
	return parseUsageCeilingPercent(meta["codex_5h_usage_ceiling_percent"]),
		parseUsageCeilingPercent(meta["codex_weekly_usage_ceiling_percent"])
}

func parseUsageCeilingPercent(raw string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 100 {
		return 0
	}
	return v
}

func buildT3CodexQuotaWindows(quota coreauth.QuotaState, fiveHourCeiling, weeklyCeiling float64, now time.Time) []t3CodeUsageQuotaWindow {
	type windowSpec struct {
		id            string
		kind          string
		label         string
		windowMinutes int
		ceiling       float64
	}
	specs := []windowSpec{
		{
			id:            "5h",
			kind:          "session",
			label:         "5-hour",
			windowMinutes: coreauth.CodexFiveHourWindowMinutes,
			ceiling:       fiveHourCeiling,
		},
		{
			id:            "weekly",
			kind:          "weekly",
			label:         "Weekly",
			windowMinutes: coreauth.CodexWeeklyWindowMinutes,
			ceiling:       weeklyCeiling,
		},
	}

	windows := make([]t3CodeUsageQuotaWindow, 0, len(specs))
	for _, spec := range specs {
		status, ok := coreauth.CodexQuotaWindowStatus(quota, spec.windowMinutes, now)
		if !ok {
			continue
		}
		entry := t3CodeUsageQuotaWindow{
			ID:          spec.id,
			Kind:        spec.kind,
			Label:       spec.label,
			UsedPercent: scaleCodexUsedPercent(status.UsedPercent, spec.ceiling),
		}
		if status.HasReset && status.ResetsAt.After(now) {
			entry.ResetsAt = status.ResetsAt.UTC().Format(time.RFC3339)
		}
		windows = append(windows, entry)
	}
	return windows
}

func scaleCodexUsedPercent(rawUsed, ceiling float64) float64 {
	used := rawUsed
	if ceiling > 0 && ceiling <= 100 {
		used = (rawUsed / ceiling) * 100
	}
	if math.IsNaN(used) || math.IsInf(used, 0) || used <= 0 {
		return 0
	}
	if used >= 100 {
		return 100
	}
	return math.Round(used*10) / 10
}

func (s *Server) resolveCodexQuotaForUsageEndpoint(ctx context.Context, auth *coreauth.Auth, now time.Time) coreauth.QuotaState {
	if auth == nil {
		return coreauth.QuotaState{}
	}
	hasPassive := len(auth.Quota.Signals) > 0 && !auth.Quota.ObservedAt.IsZero()
	if hasPassive && now.Sub(auth.Quota.ObservedAt) <= codexQuotaFreshnessWindow {
		return auth.Quota
	}

	accessToken, accountID := codexOAuthTokenAndAccountID(auth)
	if accessToken == "" || !s.claimCodexQuotaProbeSlot(auth.ID, now) {
		return auth.Quota
	}

	headers, err := s.probeCodexWhamUsage(ctx, accessToken, accountID)
	if err != nil || len(headers) == 0 {
		return auth.Quota
	}

	updated := auth.Quota.Clone()
	if updated.ObserveResponseHeadersForProvider(auth.Provider, headers, now) {
		if s.handlers != nil && s.handlers.AuthManager != nil {
			s.handlers.AuthManager.ObserveQuotaHeaders(auth.ID, headers, now)
		}
		return updated
	}
	return auth.Quota
}

func codexOAuthTokenAndAccountID(auth *coreauth.Auth) (token, accountID string) {
	if auth == nil || auth.Metadata == nil {
		return "", ""
	}
	if raw, ok := auth.Metadata["access_token"].(string); ok {
		token = strings.TrimSpace(raw)
	}
	if raw, ok := auth.Metadata["account_id"].(string); ok {
		accountID = strings.TrimSpace(raw)
	}
	return token, accountID
}

func (s *Server) claimCodexQuotaProbeSlot(authID string, now time.Time) bool {
	if s == nil || strings.TrimSpace(authID) == "" {
		return false
	}
	s.codexQuotaProbeMu.Lock()
	defer s.codexQuotaProbeMu.Unlock()
	if s.codexQuotaProbeAt == nil {
		s.codexQuotaProbeAt = make(map[string]time.Time)
	}
	if last, ok := s.codexQuotaProbeAt[authID]; ok && now.Sub(last) < codexQuotaProbeCooldown {
		return false
	}
	s.codexQuotaProbeAt[authID] = now
	return true
}

func (s *Server) probeCodexWhamUsage(ctx context.Context, accessToken, accountID string) (http.Header, error) {
	probeURL := defaultCodexWhamUsageURL
	if s != nil && strings.TrimSpace(s.codexQuotaProbeURL) != "" {
		probeURL = strings.TrimSpace(s.codexQuotaProbeURL)
	}
	client := s.codexQuotaHTTPClient
	if client == nil {
		client = &http.Client{Timeout: codexQuotaProbeTimeout}
	}

	reqCtx, cancel := context.WithTimeout(ctx, codexQuotaProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OpenAI-Beta", "codex-1")
	req.Header.Set("Originator", "Codex Desktop")
	if accountID != "" {
		req.Header.Set("Chatgpt-Account-Id", accountID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("codex wham usage returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, codexQuotaProbeMaxBytes))
	if err != nil {
		return nil, err
	}
	return parseCodexWhamUsageHeaders(body)
}

func parseCodexWhamUsageHeaders(body []byte) (http.Header, error) {
	var payload codexWhamUsagePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	headers := make(http.Header)
	if plan := strings.TrimSpace(payload.PlanType); plan != "" {
		headers.Set("X-Codex-Plan-Type", plan)
	}
	if payload.RateLimit == nil {
		return headers, nil
	}
	if payload.RateLimit.Allowed != nil {
		headers.Set("X-Codex-Allowed", strconv.FormatBool(*payload.RateLimit.Allowed))
	}
	if payload.RateLimit.LimitReached != nil {
		headers.Set("X-Codex-Limit-Reached", strconv.FormatBool(*payload.RateLimit.LimitReached))
	}
	addWhamWindowHeaders(headers, "X-Codex-Primary-", payload.RateLimit.PrimaryWindow)
	addWhamWindowHeaders(headers, "X-Codex-Secondary-", payload.RateLimit.SecondaryWindow)
	return headers, nil
}

func addWhamWindowHeaders(headers http.Header, prefix string, win *codexWhamUsageWindowDTO) {
	if win == nil || win.UsedPercent == nil || win.LimitWindowSeconds == nil {
		return
	}
	used := *win.UsedPercent
	windowMinutes := *win.LimitWindowSeconds / 60
	if math.IsNaN(used) || math.IsInf(used, 0) || used < 0 || used > 100 || windowMinutes <= 0 {
		return
	}
	headers.Set(prefix+"Used-Percent", strconv.FormatFloat(used, 'f', -1, 64))
	headers.Set(prefix+"Window-Minutes", strconv.FormatInt(windowMinutes, 10))
	if win.ResetAfterSeconds != nil && *win.ResetAfterSeconds >= 0 {
		headers.Set(prefix+"Reset-After-Seconds", strconv.FormatInt(*win.ResetAfterSeconds, 10))
	}
	if win.ResetAt != nil && *win.ResetAt > 0 {
		headers.Set(prefix+"Reset-At", strconv.FormatInt(*win.ResetAt, 10))
	}
}
