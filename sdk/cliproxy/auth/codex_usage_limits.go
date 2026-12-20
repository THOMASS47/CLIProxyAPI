package auth

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const (
	CodexFiveHourWindowMinutes = 5 * 60
	CodexWeeklyWindowMinutes   = 7 * 24 * 60

	codexFiveHourWindowMinutes = CodexFiveHourWindowMinutes
	codexWeeklyWindowMinutes   = CodexWeeklyWindowMinutes
)

// CodexQuotaWindow describes one observed Codex quota window at a point in time.
type CodexQuotaWindow struct {
	UsedPercent   float64
	ResetsAt      time.Time
	HasReset      bool
	WindowMinutes int
}

// ObserveQuotaHeaders updates an auth credential's passive quota snapshot in memory.
func (m *Manager) ObserveQuotaHeaders(authID string, headers http.Header, observedAt time.Time) bool {
	if m == nil || len(headers) == 0 {
		return false
	}
	id := strings.TrimSpace(authID)
	if id == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	auth, ok := m.auths[id]
	if !ok || auth == nil {
		return false
	}
	return auth.Quota.ObserveResponseHeadersForProvider(auth.Provider, headers, observedAt)
}

type codexUsageCeilings struct {
	fiveHour float64
	weekly   float64
}

func codexUsageCeilingsFromOptions(opts cliproxyexecutor.Options) codexUsageCeilings {
	return codexUsageCeilings{
		fiveHour: metadataUsageCeilingPercent(opts.Metadata, cliproxyexecutor.CodexFiveHourUsageCeilingPercentMetadataKey),
		weekly:   metadataUsageCeilingPercent(opts.Metadata, cliproxyexecutor.CodexWeeklyUsageCeilingPercentMetadataKey),
	}
}

func (c codexUsageCeilings) configured() bool {
	return c.fiveHour > 0 || c.weekly > 0
}

func metadataUsageCeilingPercent(metadata map[string]any, key string) float64 {
	if len(metadata) == 0 {
		return 0
	}
	raw, ok := metadata[key]
	if !ok || raw == nil {
		return 0
	}
	var value float64
	switch typed := raw.(type) {
	case float64:
		value = typed
	case float32:
		value = float64(typed)
	case int:
		value = float64(typed)
	case int64:
		value = float64(typed)
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(typed), 64)
		if err != nil {
			return 0
		}
		value = parsed
	default:
		return 0
	}
	if value <= 0 || value > 100 {
		return 0
	}
	return value
}

func codexUsageCeilingAllowsAuth(auth *Auth, opts cliproxyexecutor.Options) bool {
	ceilings := codexUsageCeilingsFromOptions(opts)
	if !ceilings.configured() || auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") {
		return true
	}
	now := time.Now()
	if ceilings.fiveHour > 0 {
		if used, ok := codexQuotaUsedPercentForWindow(auth.Quota, codexFiveHourWindowMinutes, now); ok && used >= ceilings.fiveHour {
			return false
		}
	}
	if ceilings.weekly > 0 {
		if used, ok := codexQuotaUsedPercentForWindow(auth.Quota, codexWeeklyWindowMinutes, now); ok && used >= ceilings.weekly {
			return false
		}
	}
	return true
}

// CodexQuotaWindowStatus extracts one Codex quota window (including reset time
// and reset expiry) from an observed QuotaState snapshot.
func CodexQuotaWindowStatus(quota QuotaState, windowMinutes int, now time.Time) (CodexQuotaWindow, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	for _, window := range []string{"Primary", "Secondary"} {
		prefix := "X-Codex-" + window + "-"
		minutes, errMinutes := strconv.Atoi(strings.TrimSpace(quota.Signals[prefix+"Window-Minutes"]))
		if errMinutes != nil || minutes != windowMinutes {
			continue
		}

		resetsAt, hasReset := codexQuotaWindowResetAt(quota, prefix)
		if hasReset && !now.Before(resetsAt) {
			return CodexQuotaWindow{
				UsedPercent:   0,
				ResetsAt:      resetsAt,
				HasReset:      true,
				WindowMinutes: minutes,
			}, true
		}

		used, errUsed := strconv.ParseFloat(strings.TrimSpace(quota.Signals[prefix+"Used-Percent"]), 64)
		if errUsed != nil || used < 0 || used > 100 {
			continue
		}
		return CodexQuotaWindow{
			UsedPercent:   used,
			ResetsAt:      resetsAt,
			HasReset:      hasReset,
			WindowMinutes: minutes,
		}, true
	}
	return CodexQuotaWindow{}, false
}

func codexQuotaUsedPercentForWindow(quota QuotaState, windowMinutes int, now time.Time) (float64, bool) {
	status, ok := CodexQuotaWindowStatus(quota, windowMinutes, now)
	if !ok {
		return 0, false
	}
	return status.UsedPercent, true
}

func codexQuotaWindowResetAt(quota QuotaState, prefix string) (time.Time, bool) {
	if resetAt, err := strconv.ParseInt(strings.TrimSpace(quota.Signals[prefix+"Reset-At"]), 10, 64); err == nil && resetAt > 0 {
		return time.Unix(resetAt, 0).UTC(), true
	}

	if quota.ObservedAt.IsZero() {
		return time.Time{}, false
	}
	resetAfterSeconds, err := strconv.ParseInt(strings.TrimSpace(quota.Signals[prefix+"Reset-After-Seconds"]), 10, 64)
	if err != nil || resetAfterSeconds <= 0 {
		return time.Time{}, false
	}
	return quota.ObservedAt.Add(time.Duration(resetAfterSeconds) * time.Second).UTC(), true
}

func codexQuotaWindowReset(quota QuotaState, prefix string, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	resetsAt, ok := codexQuotaWindowResetAt(quota, prefix)
	return ok && !now.Before(resetsAt)
}
