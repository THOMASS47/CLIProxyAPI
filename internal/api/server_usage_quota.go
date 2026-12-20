package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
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

type usageHubAuthFile struct {
	ID        string `json:"id"`
	AuthIndex string `json:"auth_index"`
	Provider  string `json:"provider"`
	Disabled  bool   `json:"disabled"`
}

type usageHubModel struct {
	ID string `json:"id"`
}

type usageHubAPICallRequest struct {
	AuthIndex string `json:"auth_index"`
	Method    string `json:"method"`
	URL       string `json:"url"`
}

type usageHubAPICallResponse struct {
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
}

type usageHubCodexAccount struct {
	id        string
	authIndex string
	auth      *coreauth.Auth
}

func (s *Server) usageHubCodexAccounts() []usageHubCodexAccount {
	if s == nil || s.handlers == nil || s.handlers.AuthManager == nil {
		return nil
	}
	codexAuths := activeCodexAuths(s.handlers.AuthManager.List())
	out := make([]usageHubCodexAccount, 0, len(codexAuths))
	for i, auth := range codexAuths {
		id := "Codex"
		authIndex := "codex"
		if len(codexAuths) > 1 {
			id = fmt.Sprintf("Codex %d", i+1)
			authIndex = fmt.Sprintf("codex-%d", i+1)
		}
		out = append(out, usageHubCodexAccount{
			id:        id,
			authIndex: authIndex,
			auth:      auth,
		})
	}
	return out
}

// t3CodeUsageHubAuthFilesHandler serves a read-only, client-key-authenticated
// CLIProxyAPI hub auth-files listing for T3 Code's "Add hub" usage source.
// It exposes only synthetic Codex account identifiers with no PII.
func (s *Server) t3CodeUsageHubAuthFilesHandler(c *gin.Context) {
	accounts := s.usageHubCodexAccounts()
	files := make([]usageHubAuthFile, 0, len(accounts))
	for _, acct := range accounts {
		files = append(files, usageHubAuthFile{
			ID:        acct.id,
			AuthIndex: acct.authIndex,
			Provider:  "codex",
			Disabled:  false,
		})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"files": files})
}

// t3CodeUsageHubAuthFileModelsHandler returns routed model IDs for a synthetic
// hub account so T3 Code can associate models with the hub's quota pool.
func (s *Server) t3CodeUsageHubAuthFileModelsHandler(c *gin.Context) {
	name := strings.TrimSpace(c.Query("name"))
	models := make([]usageHubModel, 0)
	if name != "" {
		for _, acct := range s.usageHubCodexAccounts() {
			if acct.id != name && acct.authIndex != name {
				continue
			}
			for _, m := range registry.GetGlobalRegistry().GetModelsForClient(acct.auth.ID) {
				if id := strings.TrimSpace(m.ID); id != "" {
					models = append(models, usageHubModel{ID: id})
				}
			}
			break
		}
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"models": models})
}

// t3CodeUsageHubAPICallHandler emulates the minimal subset of CLIProxyAPI's
// management api-call endpoint that T3 Code's hub reader uses for Codex usage.
// It never proxies arbitrary outbound requests, never exposes reset-credit
// redemption, and scales reported percentages by the client key's usage ceilings.
func (s *Server) t3CodeUsageHubAPICallHandler(c *gin.Context) {
	var req usageHubAPICallRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid api-call payload"})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.Method), http.MethodGet) {
		c.JSON(http.StatusForbidden, gin.H{"error": "usage hub is read-only"})
		return
	}

	var matched *usageHubCodexAccount
	accounts := s.usageHubCodexAccounts()
	for i := range accounts {
		if accounts[i].authIndex == strings.TrimSpace(req.AuthIndex) {
			matched = &accounts[i]
			break
		}
	}
	if matched == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown hub account"})
		return
	}

	parsedURL, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || !strings.EqualFold(parsedURL.Scheme, "https") || !strings.EqualFold(parsedURL.Host, "chatgpt.com") {
		c.JSON(http.StatusForbidden, gin.H{"error": "unsupported usage hub target"})
		return
	}

	c.Header("Cache-Control", "no-store")
	switch strings.TrimSuffix(parsedURL.Path, "/") {
	case "/backend-api/wham/rate-limit-reset-credits":
		c.JSON(http.StatusOK, usageHubAPICallResponse{
			StatusCode: http.StatusOK,
			Body:       `{"credits":[]}`,
		})
		return
	case "/backend-api/wham/usage":
		now := time.Now().UTC()
		fiveHourCeiling, weeklyCeiling := codexCeilingsFromGinContext(c)
		quota := s.resolveCodexQuotaForUsageEndpoint(c.Request.Context(), matched.auth, now)
		bodyBytes, marshalErr := buildUsageHubWhamBody(quota, fiveHourCeiling, weeklyCeiling, now)
		if marshalErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encode usage snapshot"})
			return
		}
		c.JSON(http.StatusOK, usageHubAPICallResponse{
			StatusCode: http.StatusOK,
			Body:       string(bodyBytes),
		})
		return
	default:
		c.JSON(http.StatusForbidden, gin.H{"error": "unsupported usage hub target"})
		return
	}
}

func buildUsageHubWhamBody(quota coreauth.QuotaState, fiveHourCeiling, weeklyCeiling float64, now time.Time) ([]byte, error) {
	type whamWindow struct {
		UsedPercent        float64 `json:"used_percent"`
		ResetAt            *int64  `json:"reset_at,omitempty"`
		LimitWindowSeconds int64   `json:"limit_window_seconds"`
	}
	type whamRateLimit struct {
		PrimaryWindow   *whamWindow `json:"primary_window,omitempty"`
		SecondaryWindow *whamWindow `json:"secondary_window,omitempty"`
	}
	type whamBody struct {
		PlanType  string         `json:"plan_type,omitempty"`
		RateLimit *whamRateLimit `json:"rate_limit"`
	}

	makeWindow := func(windowMinutes int, ceiling float64) *whamWindow {
		status, ok := coreauth.CodexQuotaWindowStatus(quota, windowMinutes, now)
		if !ok {
			return nil
		}
		win := &whamWindow{
			UsedPercent:        scaleCodexUsedPercent(status.UsedPercent, ceiling),
			LimitWindowSeconds: int64(windowMinutes * 60),
		}
		if status.HasReset && status.ResetsAt.After(now) {
			ts := status.ResetsAt.UTC().Unix()
			win.ResetAt = &ts
		}
		return win
	}

	planType := ""
	if quota.Signals != nil {
		planType = strings.TrimSpace(quota.Signals["X-Codex-Plan-Type"])
	}

	payload := whamBody{
		PlanType: planType,
		RateLimit: &whamRateLimit{
			PrimaryWindow:   makeWindow(coreauth.CodexFiveHourWindowMinutes, fiveHourCeiling),
			SecondaryWindow: makeWindow(coreauth.CodexWeeklyWindowMinutes, weeklyCeiling),
		},
	}
	return json.Marshal(payload)
}
