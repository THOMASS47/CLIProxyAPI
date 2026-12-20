package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	internalaccess "github.com/router-for-me/CLIProxyAPI/v8/internal/access"
	_ "github.com/router-for-me/CLIProxyAPI/v8/internal/access/config_access"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func newUsageQuotaTestServer(t *testing.T, cfg *config.Config, auths []*coreauth.Auth) (*Server, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	authManager := coreauth.NewManager(nil, nil, nil)
	for _, a := range auths {
		if _, err := authManager.Register(context.Background(), a); err != nil {
			t.Fatalf("register auth: %v", err)
		}
	}

	accessManager := sdkaccess.NewManager()
	if _, err := internalaccess.ApplyAccessProviders(accessManager, nil, cfg); err != nil {
		t.Fatalf("apply access providers: %v", err)
	}

	srv := &Server{
		handlers:      &handlers.BaseAPIHandler{AuthManager: authManager, Cfg: &cfg.SDKConfig},
		accessManager: accessManager,
		cfg:           cfg,
	}
	engine := gin.New()
	v1 := engine.Group("/v1")
	v1.Use(AuthMiddleware(accessManager))
	v1.GET("/usage/quota", srv.t3CodeUsageQuotaHandler)
	v1.GET("/usage/hub/v0/management/auth-files", srv.t3CodeUsageHubAuthFilesHandler)
	v1.GET("/usage/hub/v0/management/auth-files/models", srv.t3CodeUsageHubAuthFileModelsHandler)
	v1.POST("/usage/hub/v0/management/api-call", srv.t3CodeUsageHubAPICallHandler)
	return srv, engine
}

func TestT3CodeUsageQuotaEndpointRequiresAuthAndScalesCeilings(t *testing.T) {
	now := time.Now().UTC()
	fiveHourReset := now.Add(2 * time.Hour).Truncate(time.Second)
	weeklyReset := now.Add(72 * time.Hour).Truncate(time.Second)

	cfg := &config.Config{}
	cfg.APIKeys = []string{"bufka-key", "uncapped-key"}
	cfg.CodexUsageCeilings = map[string]config.CodexUsageCeiling{
		"bufka-key": {FiveHourPercent: 90, WeeklyPercent: 95},
	}

	codexAuth := &coreauth.Auth{
		ID:       "codex-acct-1",
		Provider: "codex",
		Metadata: map[string]any{
			"email":      "owner@example.com",
			"account_id": "secret-account-id",
		},
		Quota: coreauth.QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes":   "300",
				"X-Codex-Primary-Used-Percent":     "81",
				"X-Codex-Primary-Reset-At":         formatUnix(fiveHourReset),
				"X-Codex-Secondary-Window-Minutes": "10080",
				"X-Codex-Secondary-Used-Percent":   "20",
				"X-Codex-Secondary-Reset-At":       formatUnix(weeklyReset),
			},
		},
	}

	_, engine := newUsageQuotaTestServer(t, cfg, []*coreauth.Auth{codexAuth})

	// 1. Unauthenticated request is rejected.
	unauthRec := httptest.NewRecorder()
	engine.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/v1/usage/quota", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthRec.Code)
	}

	// 2. Capped key gets ceiling-scaled usage and optional providerInstanceId without PII.
	req := httptest.NewRequest(http.MethodGet, "/v1/usage/quota?providerInstanceId=codex-proxy", nil)
	req.Header.Set("Authorization", "Bearer bufka-key")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capped key status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "owner@example.com") || strings.Contains(rec.Body.String(), "secret-account-id") {
		t.Fatalf("response leaked PII: %s", rec.Body.String())
	}

	var resp t3CodeUsageQuotaResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Version != 1 || len(resp.Accounts) != 1 {
		t.Fatalf("unexpected response envelope: %+v", resp)
	}
	acct := resp.Accounts[0]
	if acct.ID != "codex" || acct.Label != "Codex" || acct.ProviderInstanceID != "codex-proxy" {
		t.Fatalf("unexpected account metadata: %+v", acct)
	}
	if len(acct.Windows) != 2 {
		t.Fatalf("windows count = %d, want 2: %+v", len(acct.Windows), acct.Windows)
	}
	// 81 / 90 * 100 = 90.0
	if acct.Windows[0].ID != "5h" || acct.Windows[0].Kind != "session" || acct.Windows[0].UsedPercent != 90 || acct.Windows[0].ResetsAt != fiveHourReset.Format(time.RFC3339) {
		t.Fatalf("5h window = %+v, want 90%% resetting at %s", acct.Windows[0], fiveHourReset.Format(time.RFC3339))
	}
	// 20 / 95 * 100 = 21.0526 -> 21.1
	if acct.Windows[1].ID != "weekly" || acct.Windows[1].Kind != "weekly" || acct.Windows[1].UsedPercent != 21.1 || acct.Windows[1].ResetsAt != weeklyReset.Format(time.RFC3339) {
		t.Fatalf("weekly window = %+v, want 21.1%% resetting at %s", acct.Windows[1], weeklyReset.Format(time.RFC3339))
	}

	// 3. Uncapped key sees raw percentages and invalid providerInstanceId is ignored.
	req2 := httptest.NewRequest(http.MethodGet, "/v1/usage/quota?providerInstanceId=bad%20id!", nil)
	req2.Header.Set("Authorization", "Bearer uncapped-key")
	rec2 := httptest.NewRecorder()
	engine.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("uncapped key status = %d, want 200", rec2.Code)
	}
	var resp2 t3CodeUsageQuotaResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal uncapped response: %v", err)
	}
	if resp2.Accounts[0].ProviderInstanceID != "" {
		t.Fatalf("invalid providerInstanceId should be omitted, got %q", resp2.Accounts[0].ProviderInstanceID)
	}
	if resp2.Accounts[0].Windows[0].UsedPercent != 81 || resp2.Accounts[0].Windows[1].UsedPercent != 20 {
		t.Fatalf("uncapped windows = %+v, want 81/20", resp2.Accounts[0].Windows)
	}
}

func TestT3CodeUsageQuotaCapsAt100AndResetsExpiredWindows(t *testing.T) {
	now := time.Now().UTC()
	pastReset := now.Add(-10 * time.Minute).Truncate(time.Second)
	futureReset := now.Add(48 * time.Hour).Truncate(time.Second)

	cfg := &config.Config{}
	cfg.APIKeys = []string{"bufka-key"}
	cfg.CodexUsageCeilings = map[string]config.CodexUsageCeiling{
		"bufka-key": {FiveHourPercent: 90, WeeklyPercent: 95},
	}

	codexAuth := &coreauth.Auth{
		ID:       "codex-acct-1",
		Provider: "codex",
		Quota: coreauth.QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"X-Codex-Primary-Window-Minutes":   "300",
				"X-Codex-Primary-Used-Percent":     "85",
				"X-Codex-Primary-Reset-At":         formatUnix(pastReset),
				"X-Codex-Secondary-Window-Minutes": "10080",
				"X-Codex-Secondary-Used-Percent":   "97",
				"X-Codex-Secondary-Reset-At":       formatUnix(futureReset),
			},
		},
	}

	_, engine := newUsageQuotaTestServer(t, cfg, []*coreauth.Auth{codexAuth})
	req := httptest.NewRequest(http.MethodGet, "/v1/usage/quota", nil)
	req.Header.Set("Authorization", "Bearer bufka-key")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	var resp t3CodeUsageQuotaResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// Expired 5h window should report 0% and omit resetsAt.
	if resp.Accounts[0].Windows[0].UsedPercent != 0 || resp.Accounts[0].Windows[0].ResetsAt != "" {
		t.Fatalf("expired 5h window = %+v, want 0%% and empty resetsAt", resp.Accounts[0].Windows[0])
	}
	// 97% raw with 95% ceiling clamps to 100%.
	if resp.Accounts[0].Windows[1].UsedPercent != 100 {
		t.Fatalf("over-ceiling weekly window = %+v, want 100%%", resp.Accounts[0].Windows[1])
	}
}

func TestT3CodeUsageQuotaProbesWhamOnColdStartAndCaches(t *testing.T) {
	now := time.Now().UTC()
	fiveHourReset := now.Add(3 * time.Hour).Truncate(time.Second)
	weeklyReset := now.Add(5 * 24 * time.Hour).Truncate(time.Second)

	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer test-oauth-token" {
			t.Errorf("Authorization = %q, want Bearer test-oauth-token", got)
		}
		if got := r.Header.Get("Chatgpt-Account-Id"); got != "acct-123" {
			t.Errorf("Chatgpt-Account-Id = %q, want acct-123", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type": "plus",
			"rate_limit": map[string]any{
				"primary_window": map[string]any{
					"used_percent":         45,
					"limit_window_seconds": 18000,
					"reset_at":             fiveHourReset.Unix(),
				},
				"secondary_window": map[string]any{
					"used_percent":         19,
					"limit_window_seconds": 604800,
					"reset_at":             weeklyReset.Unix(),
				},
			},
		})
	}))
	defer upstream.Close()

	cfg := &config.Config{}
	cfg.APIKeys = []string{"bufka-key"}
	cfg.CodexUsageCeilings = map[string]config.CodexUsageCeiling{
		"bufka-key": {FiveHourPercent: 90, WeeklyPercent: 95},
	}

	codexAuth := &coreauth.Auth{
		ID:       "codex-cold",
		Provider: "codex",
		Metadata: map[string]any{
			"access_token": "test-oauth-token",
			"account_id":   "acct-123",
		},
	}

	srv, engine := newUsageQuotaTestServer(t, cfg, []*coreauth.Auth{codexAuth})
	srv.codexQuotaProbeURL = upstream.URL
	srv.codexQuotaHTTPClient = upstream.Client()

	for attempt := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/v1/usage/quota", nil)
		req.Header.Set("Authorization", "Bearer bufka-key")
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d status = %d, want 200", attempt, rec.Code)
		}
		var resp t3CodeUsageQuotaResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("attempt %d unmarshal: %v", attempt, err)
		}
		// 45/90 = 50%, 19/95 = 20%
		if len(resp.Accounts) != 1 || len(resp.Accounts[0].Windows) != 2 {
			t.Fatalf("attempt %d unexpected response: %+v", attempt, resp)
		}
		if resp.Accounts[0].Windows[0].UsedPercent != 50 || resp.Accounts[0].Windows[1].UsedPercent != 20 {
			t.Fatalf("attempt %d windows = %+v, want 50/20", attempt, resp.Accounts[0].Windows)
		}
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("wham probe calls = %d, want 1 (cached in AuthManager)", got)
	}
	// Verify AuthManager passive quota was warmed too.
	listed := srv.handlers.AuthManager.List()
	if len(listed) != 1 || listed[0].Quota.Signals["X-Codex-Primary-Used-Percent"] != "45" {
		t.Fatalf("AuthManager quota was not warmed: %+v", listed)
	}
}

func formatUnix(ts time.Time) string {
	return strconv.FormatInt(ts.Unix(), 10)
}

func TestT3CodeUsageHubShimScalesCeilingsAndStaysReadOnly(t *testing.T) {
	now := time.Now().UTC()
	fiveHourReset := now.Add(2 * time.Hour).Truncate(time.Second)
	weeklyReset := now.Add(72 * time.Hour).Truncate(time.Second)

	cfg := &config.Config{}
	cfg.APIKeys = []string{"bufka-key"}
	cfg.CodexUsageCeilings = map[string]config.CodexUsageCeiling{
		"bufka-key": {FiveHourPercent: 90, WeeklyPercent: 95},
	}

	codexAuth := &coreauth.Auth{
		ID:       "codex-acct-1",
		Provider: "codex",
		Metadata: map[string]any{
			"email":      "owner@example.com",
			"account_id": "secret-account-id",
		},
		Quota: coreauth.QuotaState{
			ObservedAt: now,
			Signals: map[string]string{
				"X-Codex-Plan-Type":                "plus",
				"X-Codex-Primary-Window-Minutes":   "300",
				"X-Codex-Primary-Used-Percent":     "81",
				"X-Codex-Primary-Reset-At":         formatUnix(fiveHourReset),
				"X-Codex-Secondary-Window-Minutes": "10080",
				"X-Codex-Secondary-Used-Percent":   "19",
				"X-Codex-Secondary-Reset-At":       formatUnix(weeklyReset),
			},
		},
	}

	_, engine := newUsageQuotaTestServer(t, cfg, []*coreauth.Auth{codexAuth})

	// 1. Unauthenticated auth-files rejected.
	unauthRec := httptest.NewRecorder()
	engine.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/v1/usage/hub/v0/management/auth-files", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated hub auth-files status = %d, want 401", unauthRec.Code)
	}

	// 2. auth-files lists synthetic Codex account with no PII.
	filesReq := httptest.NewRequest(http.MethodGet, "/v1/usage/hub/v0/management/auth-files", nil)
	filesReq.Header.Set("Authorization", "Bearer bufka-key")
	filesRec := httptest.NewRecorder()
	engine.ServeHTTP(filesRec, filesReq)
	if filesRec.Code != http.StatusOK {
		t.Fatalf("auth-files status = %d, want 200: %s", filesRec.Code, filesRec.Body.String())
	}
	if strings.Contains(filesRec.Body.String(), "owner@example.com") || strings.Contains(filesRec.Body.String(), "secret-account-id") {
		t.Fatalf("auth-files leaked PII: %s", filesRec.Body.String())
	}
	var filesResp struct {
		Files []usageHubAuthFile `json:"files"`
	}
	if err := json.Unmarshal(filesRec.Body.Bytes(), &filesResp); err != nil {
		t.Fatalf("unmarshal auth-files: %v", err)
	}
	if len(filesResp.Files) != 1 || filesResp.Files[0].ID != "Codex" || filesResp.Files[0].AuthIndex != "codex" || filesResp.Files[0].Provider != "codex" {
		t.Fatalf("unexpected auth-files response: %+v", filesResp.Files)
	}

	// 3. api-call for wham/usage returns ceiling-scaled percentages and window lengths.
	apiCall := func(payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/usage/hub/v0/management/api-call", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer bufka-key")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	usageRec := apiCall(`{"auth_index":"codex","method":"GET","url":"https://chatgpt.com/backend-api/wham/usage"}`)
	if usageRec.Code != http.StatusOK {
		t.Fatalf("wham/usage status = %d, want 200: %s", usageRec.Code, usageRec.Body.String())
	}
	var wrapper usageHubAPICallResponse
	if err := json.Unmarshal(usageRec.Body.Bytes(), &wrapper); err != nil {
		t.Fatalf("unmarshal api-call wrapper: %v", err)
	}
	if wrapper.StatusCode != http.StatusOK {
		t.Fatalf("wrapper status_code = %d, want 200", wrapper.StatusCode)
	}
	var wham codexWhamUsagePayload
	if err := json.Unmarshal([]byte(wrapper.Body), &wham); err != nil {
		t.Fatalf("unmarshal wham body: %v", err)
	}
	if wham.PlanType != "plus" || wham.RateLimit == nil || wham.RateLimit.PrimaryWindow == nil || wham.RateLimit.SecondaryWindow == nil {
		t.Fatalf("unexpected wham payload: %+v", wham)
	}
	// 81/90 = 90%, 19/95 = 20%
	if *wham.RateLimit.PrimaryWindow.UsedPercent != 90 || *wham.RateLimit.PrimaryWindow.LimitWindowSeconds != 18000 || *wham.RateLimit.PrimaryWindow.ResetAt != fiveHourReset.Unix() {
		t.Fatalf("primary window = %+v, want 90%% / 18000s / %d", wham.RateLimit.PrimaryWindow, fiveHourReset.Unix())
	}
	if *wham.RateLimit.SecondaryWindow.UsedPercent != 20 || *wham.RateLimit.SecondaryWindow.LimitWindowSeconds != 604800 || *wham.RateLimit.SecondaryWindow.ResetAt != weeklyReset.Unix() {
		t.Fatalf("secondary window = %+v, want 20%% / 604800s / %d", wham.RateLimit.SecondaryWindow, weeklyReset.Unix())
	}

	// 4. rate-limit-reset-credits returns empty list; consume POST and arbitrary URLs are forbidden.
	creditsRec := apiCall(`{"auth_index":"codex","method":"GET","url":"https://chatgpt.com/backend-api/wham/rate-limit-reset-credits"}`)
	if creditsRec.Code != http.StatusOK || !strings.Contains(creditsRec.Body.String(), `\"credits\":[]`) {
		t.Fatalf("credits response = %d %s, want 200 empty credits", creditsRec.Code, creditsRec.Body.String())
	}
	consumeRec := apiCall(`{"auth_index":"codex","method":"POST","url":"https://chatgpt.com/backend-api/wham/rate-limit-reset-credits/consume"}`)
	if consumeRec.Code != http.StatusForbidden {
		t.Fatalf("consume POST status = %d, want 403", consumeRec.Code)
	}
	evilRec := apiCall(`{"auth_index":"codex","method":"GET","url":"https://evil.example/steal-token"}`)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("arbitrary URL status = %d, want 403", evilRec.Code)
	}
}
