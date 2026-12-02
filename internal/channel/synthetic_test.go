package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/audit"
	"github.com/aidotmarket/aim-data-gateway/internal/door"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	"github.com/coder/websocket"
)

const syntheticGateway = "11111111-1111-4111-8111-111111111111"
const syntheticTest = "44444444-4444-4444-8444-444444444444"

func syntheticControl() map[string]any {
	return map[string]any{
		"protocol": 1, "request_seq": uint64(1), "gateway_id": syntheticGateway,
		"test_id": syntheticTest, "nonce": strings.Repeat("a", 32), "door_epoch": 0,
		"door_url": "https://door.example", "kind": "light", "form": "header", "expires_at": int64(60),
	}
}

func TestSyntheticStrictControl(t *testing.T) {
	encode := func(fields map[string]any) string {
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	valid := syntheticControl()
	a, ok := syntheticRequest(encode(valid), syntheticGateway)
	if !ok || a.RequestSeq != 1 || a.DoorEpoch != 0 || a.ExpiresAt != 60 {
		t.Fatal("valid smallest request rejected")
	}
	for key := range valid {
		t.Run("missing "+key, func(t *testing.T) {
			fields := syntheticControl()
			delete(fields, key)
			if _, ok := syntheticRequest(encode(fields), syntheticGateway); ok {
				t.Fatal("missing required field accepted")
			}
			fields[key] = nil
			if _, ok := syntheticRequest(encode(fields), syntheticGateway); ok {
				t.Fatal("null field accepted")
			}
		})
	}
	for key, bad := range map[string][]any{
		"protocol":    {0, 2, "1", true},
		"request_seq": {0, -1, "1", json.Number("18446744073709551616"), json.Number("1.0"), json.Number("1e0")},
		"door_epoch":  {-1, "0", json.Number("1.0"), json.Number("9223372036854775808")},
		"expires_at":  {59, -1, "60", json.Number("60.0")},
		"test_id":     {"not-a-uuid", strings.ToUpper(syntheticTest[:18] + "a" + syntheticTest[19:]), syntheticTest + "/x"},
		"gateway_id":  {"not-a-uuid", "22222222-2222-4222-8222-222222222222"},
		"nonce":       {strings.Repeat("a", 31), strings.Repeat("g", 32), strings.Repeat("A", 32)},
		"kind":        {"other", []string{"full"}}, "form": {"other", 2},
		"door_url": {
			"http://door.example", "HTTPS://door.example", "https://DOOR.example", "https://",
			"https:///path", "https://door.example/", "https://door.example/path", "https://door.example?",
			"https://door.example?a=b", "https://door.example#", "https://door.example#x",
			"https://name@door.example", "https://door.example:443", "https://door.example:8443",
			"https://door.example:", "https://door.example.", "https://[door.example]", "https://bücher.example",
			"https://[2001:0db8::1]", "https://[fe80::1%25eth0]", " https://door.example",
			"https://a..example.com", "https://a." + strings.Repeat("b", 64) + ".example.com",
		},
	} {
		for _, value := range bad {
			t.Run(fmt.Sprintf("%s/%v", key, value), func(t *testing.T) {
				fields := syntheticControl()
				fields[key] = value
				if _, ok := syntheticRequest(encode(fields), syntheticGateway); ok {
					t.Fatal("invalid field accepted")
				}
			})
		}
	}
	for _, origin := range []string{"https://xn--bcher-kva.example", "https://203.0.113.1", "https://[2001:db8::1]", "https://a." + strings.Repeat("b", 63) + ".example.com"} {
		valid["door_url"] = origin
		valid["request_seq"] = uint64(math.MaxUint64)
		if req, ok := syntheticRequest(encode(valid), syntheticGateway); !ok || req.RequestSeq != math.MaxUint64 {
			t.Fatal("normalized origin or max sequence rejected")
		}
	}
	for _, name := range []string{"file_id", "path", "bytes", "size_bytes", "redirect", "Gateway_ID"} {
		fields := syntheticControl()
		fields[name] = "injected"
		if _, ok := syntheticRequest(encode(fields), syntheticGateway); ok {
			t.Fatal("extra control key accepted")
		}
	}
	cased := syntheticControl()
	cased["Door_epoch"] = cased["door_epoch"]
	delete(cased, "door_epoch")
	if _, ok := syntheticRequest(encode(cased), syntheticGateway); ok {
		t.Fatal("case-insensitive key accepted")
	}
	b := encode(syntheticControl())
	if _, ok := syntheticRequest(b[:len(b)-1]+`,"door_epoch":1}`, syntheticGateway); ok {
		t.Fatal("duplicate inner key accepted")
	}
	for _, raw := range []string{
		`{"synthetic_request":` + b + `,"ack":1}`,
		`{"synthetic_request":` + b + `,"synthetic_request":` + b + `}`,
		`{"synthetic_request":` + b + `}{}`,
	} {
		if kind, _, _ := parseControl([]byte(raw)); kind != "" {
			t.Fatal("extra, duplicate or trailing frame passed")
		}
	}
}

func TestSyntheticChannelLifecycle(t *testing.T) {
	c, entries := fixture(t)
	c.Synthetic = &door.Synthetic{}
	acked := make(chan struct{}, 1)
	c.Delivered = func(context.Context, audit.Entry) error {
		acked <- struct{}{}
		return nil
	}
	handler := (&door.Door{Synthetic: c.Synthetic}).Handler()
	latest, err := audit.Hash(entries[len(entries)-1])
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"gateway": c.State.Private.Public().(ed25519.PublicKey)}
	fetch := func(secret string, ranged bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/v1/synthetic/"+syntheticTest, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		if ranged {
			req.Header.Set("Range", "bytes=0-2047")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	run := func(reconnect bool) string {
		t.Helper()
		secrets := make(chan string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer ws.CloseNow()
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			send := func(body []byte) bool {
				t.Helper()
				if err := ws.Write(ctx, websocket.MessageText, body); err != nil {
					t.Error(err)
					return false
				}
				return true
			}
			dispatch := func(seq uint64, form string, origins ...string) bool {
				fields := syntheticControl()
				fields["request_seq"] = seq
				fields["form"] = form
				if len(origins) > 0 {
					fields["door_url"] = origins[0]
				}
				body, _ := json.Marshal(map[string]any{"synthetic_request": fields})
				return send(body)
			}
			read := func(seq uint64) string {
				t.Helper()
				_, raw, err := ws.Read(ctx)
				var frame map[string]string
				var claims struct {
					wire.SyntheticFields
					Size   int    `json:"size_bytes"`
					Digest string `json:"sha256"`
					Secret string `json:"fetch_secret"`
					IAT    int64  `json:"iat"`
					EXP    int64  `json:"exp"`
				}
				if err != nil || json.Unmarshal(raw, &frame) != nil || len(frame) != 1 ||
					wire.Verify(frame["synthetic_commitment"], "aim-synthetic+jwt", keys, &claims) != nil ||
					claims.RequestSeq != seq || claims.IAT != 0 || claims.EXP != 60 || claims.Size != 4096 ||
					claims.GatewayID != syntheticGateway || claims.TestID != syntheticTest || claims.DoorURL != "https://door.example" ||
					len(claims.Secret) != 43 || len(claims.Digest) != 64 {
					t.Errorf("missing valid commitment for sequence %d: %v", seq, err)
					return ""
				}
				return claims.Secret
			}
			if !send([]byte(`{"nonce":"` + strings.Repeat("a", 64) + `"}`)) {
				return
			}
			_, hello, err := ws.Read(ctx)
			var claims wire.Hello
			if err != nil || wire.Verify(string(hello), "aim-hello+jwt", keys, &claims) != nil ||
				!slices.Equal(claims.Capabilities, []string{"synthetic_download_v1"}) {
				t.Error("hello missing signed capability")
				return
			}
			if !dispatch(100, "header") || !send([]byte(fmt.Sprintf(`{"resume":{"seq":%d,"entry_hash":%q}}`, len(entries), latest))) {
				return
			}
			if reconnect {
				if dispatch(1, "header") {
					secrets <- read(1)
				}
				return
			}
			// An invalid origin must leave sequence 1 and the slot available for the valid request.
			if !dispatch(1, "header", "https://a..example.com") ||
				!dispatch(1, "header", "https://a."+strings.Repeat("b", 64)+".example.com") || !dispatch(1, "header") {
				return
			}
			first := read(1)
			if first == "" || !dispatch(9, "query") || !dispatch(1, "header") {
				return
			}
			// A repeated ack proves the competing requests reached the control loop
			// before we release the live object.
			if !send([]byte(`{"ack":1}`)) {
				return
			}
			select {
			case <-acked:
			case <-ctx.Done():
				t.Error("control loop did not reach ack")
				return
			}
			if w := fetch(first, false); w.Code != 200 {
				t.Errorf("live object replaced by concurrent request: %d", w.Code)
				return
			}
			if !dispatch(2, "header") {
				return
			}
			second := read(2)
			if second == "" || second == first || fetch(second, true).Code != 416 {
				t.Error("second admitted object did not consume on authenticated error")
				return
			}
			if !dispatch(1, "header") || !dispatch(2, "header") || !dispatch(math.MaxUint64, "range") {
				return
			}
			last := read(math.MaxUint64)
			if last == "" || fetch(last, true).Code != 206 {
				t.Error("first Range leg failed")
				return
			}
			secrets <- last
			_ = ws.Close(websocket.StatusCode(4403), "gateway_revoked")
		}))
		defer srv.Close()
		c.URL = "ws" + strings.TrimPrefix(srv.URL, "http")
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		err := c.Connect(ctx)
		if !reconnect && websocket.CloseStatus(err) != 4403 {
			t.Errorf("wanted revocation close, got %v", err)
		}
		select {
		case secret := <-secrets:
			return secret
		default:
			t.Fatal("channel did not complete its scripted exchange")
			return ""
		}
	}
	revoked := run(false)
	req := httptest.NewRequest("GET", "/v1/synthetic/"+syntheticTest+"?t="+revoked, nil)
	req.Header.Set("Range", "bytes=2048-")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if revoked == "" || w.Code != 401 {
		t.Fatal("gateway revocation left live state")
	}
	if secret := run(true); secret == "" || fetch(secret, false).Code != 401 {
		t.Fatal("connection sequence did not reset or disconnect left live state")
	}
	got, err := c.Log.Entries()
	if err != nil || !reflect.DeepEqual(got, entries) {
		t.Fatal("synthetic traffic changed persistent audit entries")
	}
}

func TestSyntheticHelloLegacyEncoding(t *testing.T) {
	old := wire.Hello{GatewayID: syntheticGateway, Nonce: strings.Repeat("a", 64), Time: "2026-01-01T00:00:00Z", Version: "1.0.0"}
	nilCaps, err := wire.Canonical(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Capabilities = []string{}
	emptyCaps, err := wire.Canonical(old)
	if err != nil || bytes.Contains(emptyCaps, []byte("capabilities")) || !bytes.Equal(nilCaps, emptyCaps) {
		t.Fatal("legacy hello encoding changed")
	}
}
