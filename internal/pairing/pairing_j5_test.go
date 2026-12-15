package pairing

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestJ506InitialPairingRejectsPermanent4xxWithoutRetryHint(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"invalid_pairing_code", 400},
		{"pairing_code_expired", 410},
		{"pairing_creation_retired", 409},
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
			if !strings.Contains(err.Error(), tc.code) {
				t.Fatalf("expected error code %q in %q", tc.code, err.Error())
			}
		})
	}
}
