package pairing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestJ506InitialPairingRejectsPermanent4xxWithoutRetryHint(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
		want   string
	}{
		{"invalid_pairing_code", 400, "pairing rejected: check your pairing code"},
		{"pairing_code_expired", 410, "pairing code expired: create a new pairing attempt in the dashboard"},
		{"pairing_creation_retired", 409, "pairing attempt retired: create a new pairing attempt in the dashboard"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			dir := t.TempDir()
			err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				return reply(tc.status, `{"error":{"code":"`+tc.code+`"}}`), nil
			}, func() ([]byte, error) { return []byte(testCode), nil })
			if err == nil {
				t.Fatal("expected permanent pairing rejection")
			}
			if errors.Is(err, errRetry) {
				t.Fatalf("permanent %d %s should not wrap errRetry: %v", tc.status, tc.code, err)
			}
			if err.Error() != tc.want {
				t.Fatalf("got %q, want %q", err.Error(), tc.want)
			}
		})
	}
}

func TestJ506InitialAndRecoveryErrorsUseSafeRetry(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		status     int
	}{
		{"reflected-code", testCode, 400},
		{"arbitrary-text", "private diagnostic\nwith control text", 400},
		{"empty-code", "", 400},
		{"retry-code", "pairing_retry", 409},
		{"request-timeout", "invalid_pairing_code", 408},
		{"rate-limit", "pairing_code_expired", 429},
		{"server-error", "pairing_creation_retired", 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				request(t, r, dir, false)
				return reply(tc.status, fmt.Sprintf(`{"error":{"code":%s}}`, jsonString(t, tc.code))), nil
			}, promptCode)
			if !errors.Is(err, errRetry) || err.Error() != fmt.Sprintf("HTTP %d: %s", tc.status, errRetry) {
				t.Fatalf("unexpected initial error: %v", err)
			}
			err = pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				request(t, r, dir, true)
				return reply(400, `{"error":{"code":"invalid_pairing_code"}}`), nil
			}, noPrompt(t))
			if !errors.Is(err, errRetry) || !strings.HasPrefix(err.Error(), "HTTP 400: ") {
				t.Fatalf("unexpected recovery error: %v", err)
			}
			if err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				request(t, r, dir, true)
				return pinsResponse(), nil
			}, noPrompt(t)); err != nil {
				t.Fatalf("retry failed to recover: %v", err)
			}
		})
	}
}

func jsonString(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
