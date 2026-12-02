package pairing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

const testCode = "0123456789AB"

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixturePins() Pins {
	return Pins{
		GatewayID:      "11111111-1111-4111-8111-111111111111",
		PermissionKeys: []wire.Key{{KID: "perm", Alg: "EdDSA", Key: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}},
		ListingKeys:    []wire.Key{{KID: "listing", Alg: "EdDSA", Key: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}},
		ScanSpecKeys:   []wire.Key{{KID: "scan", Alg: "EdDSA", Key: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))}},
		MinimumVersion: "1.0.0",
		CanaryHost:     "canary.test",
		CanaryZone:     "test",
	}
}

func pinsResponse() *http.Response {
	b, _ := json.Marshal(fixturePins())
	return reply(http.StatusOK, string(b))
}

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func request(t *testing.T, r *http.Request, dir string, recovery bool) identity {
	t.Helper()
	var body struct {
		Code      string
		Public    string `json:"gateway_public_key"`
		ID        string `json:"pair_request_id"`
		Version   string
		TS        int64
		Signature string
	}
	raw, err := io.ReadAll(r.Body)
	var fields map[string]any
	if err != nil || json.Unmarshal(raw, &body) != nil || json.Unmarshal(raw, &fields) != nil {
		t.Fatal("invalid request body")
	}
	defer r.Body.Close()
	path := "/api/v1/gateway-channel/pair"
	if recovery {
		path += "-recovery"
	}
	if r.Method != "POST" || r.URL.Path != path || r.Header.Get("Content-Type") != "application/json" || len(fields) != 4 {
		t.Fatal("incorrect pairing request shape")
	}
	id := savedIdentity(t, dir)
	pub := id.Key.Public().(ed25519.PublicKey)
	if body.ID != id.ID || body.Public != hex.EncodeToString(pub) {
		t.Fatal("request did not use the already-persisted identity")
	}
	if recovery {
		// Independent backend-format vector. JSON has sorted keys and no spaces.
		proof := fmt.Sprintf(`{"gateway_public_key":"%s","op":"pair_recovery_v1","pair_request_id":"%s","ts":%d}`, body.Public, body.ID, body.TS)
		sig, err := hex.DecodeString(body.Signature)
		if err != nil || body.Signature != strings.ToLower(body.Signature) || !ed25519.Verify(pub, []byte(proof), sig) ||
			body.TS < time.Now().Unix()-10 || body.TS > time.Now().Unix()+10 || body.Code != "" || body.Version != "" {
			t.Fatal("invalid recovery proof")
		}
	} else if body.Code != testCode || body.Version != "1.0.0" {
		t.Fatal("incorrect pair request")
	}
	return id
}

func savedIdentity(t *testing.T, dir string) identity {
	t.Helper()
	var id identity
	b := readFile(t, filepath.Join(dir, identityFile))
	if json.Unmarshal(b, &id) != nil || id.Schema != 1 || !wire.ValidUUID(id.ID) || id.ID[14] != '4' ||
		!strings.ContainsRune("89ab", rune(id.ID[19])) || len(id.Key) != 64 || len(id.Secret) != 32 {
		t.Fatal("invalid saved identity")
	}
	return id
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func promptCode() ([]byte, error) { return []byte(testCode), nil }

func noPrompt(t *testing.T) func() ([]byte, error) {
	return func() ([]byte, error) {
		t.Helper()
		t.Fatal("unexpected code prompt")
		return nil, nil
	}
}

func pairWith(t *testing.T, dir string, roundTrip transport, prompt func() ([]byte, error)) error {
	t.Helper()
	return Pair(t.Context(), dir, "1.0.0", PairURL, &http.Client{Transport: roundTrip}, prompt)
}

func TestPairRecovery(t *testing.T) {
	for _, loss := range []string{"before commit", "after commit", "malformed response", "server error"} {
		t.Run(loss, func(t *testing.T) {
			dir := t.TempDir()
			code := []byte(testCode)
			if err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				request(t, r, dir, false)
				switch loss {
				case "malformed response":
					return reply(200, `{"gateway_id":`), nil
				case "server error":
					return reply(503, "{}"), nil
				default:
					return nil, errors.New("lost pair response")
				}
			}, func() ([]byte, error) { return code, nil }); !errors.Is(err, errRetry) {
				t.Fatalf("pair error = %v", err)
			}
			if !bytes.Equal(code, make([]byte, len(code))) {
				t.Fatal("code buffer was not cleared")
			}
			raw := readFile(t, filepath.Join(dir, identityFile))
			prompt := noPrompt(t)
			absent := loss == "before commit"
			if absent {
				prompt = promptCode
			}
			var calls []string
			if err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				recovery := len(calls) == 0
				request(t, r, dir, recovery)
				calls = append(calls, r.URL.Path)
				if recovery && absent {
					return reply(404, `{"error":{"code":"pairing_registration_absent"}}`), nil
				}
				return pinsResponse(), nil
			}, prompt); err != nil {
				t.Fatal(err)
			}
			if len(calls) != 1+btoi(absent) {
				t.Fatalf("unexpected requests: %v", calls)
			}
			if !bytes.Equal(raw, readFile(t, filepath.Join(dir, identityFile))) {
				t.Fatal("identity was replaced")
			}
			assertCompleted(t, dir, savedIdentity(t, dir))
		})
	}
}

func btoi(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestPairRecoveryRefusesUncertainOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"unavailable", `{"error":{"code":"pairing_recovery_unavailable"}}`, 400},
		{"wrong 404", `{"error":{"code":"not_found"}}`, 404},
		{"absence with wrong status", `{"error":{"code":"pairing_registration_absent"}}`, 500},
		{"rate limit", "{}", 429},
		{"bad JSON", "{", 200},
		{"redirect", "", 307},
		{"network error", "", 0},
		{"timeout", "", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			raw, _ := json.Marshal(newIdentity())
			writeFile(t, filepath.Join(dir, identityFile), raw)
			called := 0
			err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
				called++
				request(t, r, dir, true)
				switch tc.status {
				case 0:
					return nil, errors.New(testCode)
				case -1:
					return nil, context.DeadlineExceeded
				}
				resp := reply(tc.status, tc.body)
				if tc.status == 307 {
					resp.Header = http.Header{"Location": []string{"https://example.invalid/"}}
				}
				return resp, nil
			}, noPrompt(t))
			if !errors.Is(err, errRetry) || strings.Contains(err.Error(), testCode) || called != 1 {
				t.Fatalf("unexpected retry outcome or request count: %d", called)
			}
			if !bytes.Equal(raw, readFile(t, filepath.Join(dir, identityFile))) {
				t.Fatal("identity changed")
			}
			if _, err := Load(dir); !errors.Is(err, errUnpaired) {
				t.Fatalf("invalid response completed volume: %v", err)
			}
		})
	}
}

func TestPairRecoveryRejectsInvalidPins(t *testing.T) {
	for _, invalid := range []func(*Pins){
		func(p *Pins) { p.ScanSpecKeys[0].KID = p.ListingKeys[0].KID },
		func(p *Pins) { p.PermissionKeys[0].Key = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) },
	} {
		dir := t.TempDir()
		raw, _ := json.Marshal(newIdentity())
		writeFile(t, filepath.Join(dir, identityFile), raw)
		err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
			request(t, r, dir, true)
			pins := fixturePins()
			invalid(&pins)
			b, _ := json.Marshal(pins)
			return reply(200, string(b)), nil
		}, noPrompt(t))
		if !errors.Is(err, errRetry) {
			t.Fatalf("invalid pins accepted: %v", err)
		}
		for _, name := range []string{"pins.json", completeFile} {
			if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Fatalf("published %s without valid pins", name)
			}
		}
	}
}

func assertCompleted(t *testing.T, dir string, expected identity) {
	t.Helper()
	for _, load := range []func(string) (State, error){Load, ReadOnlyState} {
		s, err := load(dir)
		if err != nil || !bytes.Equal(s.Private, expected.Key) || !bytes.Equal(s.Secret, expected.Secret) || !reflect.DeepEqual(s.Pins, fixturePins()) {
			t.Fatalf("completed volume failed to load: %v", err)
		}
	}
}

func TestPairRejectsPartiallyRestoredVolume(t *testing.T) {
	for _, tc := range []struct {
		name  string
		isDir bool
	}{
		{name: "gateway.db"},
		{name: ".pairing-staging", isDir: true},
		{name: "." + identityFile + "-12345", isDir: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.name)
			if tc.isDir {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				writeFile(t, path, nil)
			}
			err := pairWith(t, dir, func(*http.Request) (*http.Response, error) {
				t.Fatal("partially restored volume performed remote I/O")
				return nil, nil
			}, noPrompt(t))
			if err == nil || errors.Is(err, errUnpaired) {
				t.Fatalf("expected refusal to pair a partially restored volume, got %v", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, identityFile)); !os.IsNotExist(err) {
				t.Fatalf("expected no identity file, got %v", err)
			}
			if _, err := ReadOnlyState(dir); err == nil || errors.Is(err, errUnpaired) {
				t.Fatalf("expected read-only state to reject a partial restore, got %v", err)
			}
		})
	}
}

func TestPairRejectsPartialRestoreWithIdentity(t *testing.T) {
	for _, name := range []string{"gateway.db", "audit", "identity.key", "secret.bin"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			raw, err := json.Marshal(newIdentity())
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, identityFile), raw)
			path := filepath.Join(dir, name)
			if name == "audit" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				writeFile(t, path, nil)
			}
			assertIncomplete := func(err error) {
				t.Helper()
				if err == nil || err.Error() != "incomplete gateway state; restore the completed volume" {
					t.Fatalf("expected incomplete gateway state, got %v", err)
				}
			}
			assertIncomplete(pairWith(t, dir, func(*http.Request) (*http.Response, error) {
				t.Fatal("partially restored volume performed remote I/O")
				return nil, nil
			}, noPrompt(t)))
			_, err = ReadOnlyState(dir)
			assertIncomplete(err)
			if !bytes.Equal(raw, readFile(t, filepath.Join(dir, identityFile))) {
				t.Fatal("identity changed")
			}
		})
	}
}

func TestPairRestartsAbandonedIdentityWrite(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, lockFile), nil)
	writeFile(t, filepath.Join(dir, "."+identityFile+"-12345"), []byte("{"))
	if _, err := ReadOnlyState(dir); !errors.Is(err, errUnpaired) {
		t.Fatalf("expected an unpaired volume, got %v", err)
	}
	if err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
		request(t, r, dir, false)
		return pinsResponse(), nil
	}, promptCode); err != nil {
		t.Fatal(err)
	}
	assertCompleted(t, dir, savedIdentity(t, dir))
}

func TestPairCompletedVolumes(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint("legacy=", legacy), func(t *testing.T) {
			dir := t.TempDir()
			var expected identity
			if legacy {
				expected = newIdentity()
				writeFile(t, filepath.Join(dir, "identity.key"), expected.Key)
				writeFile(t, filepath.Join(dir, "secret.bin"), expected.Secret)
				pins, _ := json.Marshal(fixturePins())
				writeFile(t, filepath.Join(dir, "pins.json"), pins)
				writeFile(t, filepath.Join(dir, completeFile), []byte("paired\n"))
			} else {
				if err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
					request(t, r, dir, false)
					return pinsResponse(), nil
				}, promptCode); err != nil {
					t.Fatal(err)
				}
				expected = savedIdentity(t, dir)
				for _, name := range []string{"identity.key", "secret.bin"} {
					if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
						t.Fatalf("new volume published %s", name)
					}
				}
			}
			writeFile(t, filepath.Join(dir, "gateway.db"), nil)
			if err := os.Mkdir(filepath.Join(dir, "audit"), 0700); err != nil {
				t.Fatal(err)
			}
			assertCompleted(t, dir, expected)
			before, _ := os.ReadDir(dir)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			stdout := os.Stdout
			os.Stdout = writer
			defer func() { os.Stdout = stdout }()
			err = pairWith(t, dir, func(*http.Request) (*http.Response, error) {
				t.Fatal("completed volume performed remote I/O")
				return nil, nil
			}, noPrompt(t))
			os.Stdout = stdout
			writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			if output, err := io.ReadAll(reader); err != nil || string(output) != "Already paired\n" {
				t.Fatalf("unexpected completed pairing output: %q, %v", output, err)
			}
			after, _ := os.ReadDir(dir)
			if len(after) != len(before)+btoi(legacy) {
				t.Fatal("completed pairing modified volume layout")
			}
			if legacy {
				if !bytes.Equal(expected.Key, readFile(t, filepath.Join(dir, "identity.key"))) ||
					!bytes.Equal(expected.Secret, readFile(t, filepath.Join(dir, "secret.bin"))) {
					t.Fatal("legacy key files changed")
				}
			}
			for _, name := range after {
				info, err := name.Info()
				want := os.FileMode(0600)
				if name.Name() == "audit" {
					want = 0700
				}
				if err != nil || info.Mode().Perm() != want {
					t.Fatalf("incorrect mode for %s", name.Name())
				}
			}
			if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
				t.Fatal("incorrect state directory mode")
			}
		})
	}
}

func TestPairRejectsSymlinkedState(t *testing.T) {
	target := t.TempDir()
	for _, name := range []string{identityFile, completeFile, "identity.key", "secret.bin", "pins.json", lockFile, "volume"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			if name == "volume" {
				dir = path + "/"
			}
			if err := pairWith(t, dir, nil, noPrompt(t)); err == nil {
				t.Fatal("pair accepted symlinked state")
			}
			if _, err := ReadOnlyState(dir); err == nil || errors.Is(err, errUnpaired) {
				t.Fatal("load accepted symlinked state")
			}
		})
	}
}

func TestPairDoesNotReplaceInvalidIdentityOrIncompleteLegacy(t *testing.T) {
	for _, name := range []string{identityFile, "identity.key", "pins.json", "secret.bin"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			writeFile(t, path, []byte("partial"))
			if err := pairWith(t, dir, nil, noPrompt(t)); err == nil {
				t.Fatal("pair accepted invalid or incomplete state")
			}
			if string(readFile(t, path)) != "partial" {
				t.Fatal("existing state was overwritten")
			}
		})
	}
}
