package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/config"
	"github.com/aidotmarket/aim-data-gateway/internal/ids"
	"github.com/aidotmarket/aim-data-gateway/internal/inventory"
	"github.com/aidotmarket/aim-data-gateway/internal/pairing"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

func TestDescribeGzipUsesPlainContentAndHeaderGate(t *testing.T) {
	compress := func(body []byte) []byte {
		t.Helper()
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		if _, err := z.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	for _, tc := range []struct {
		name, extension string
		content         []byte
		header          []string
		rows            int64
	}{
		{"approved", ".csv", []byte("name,count\nItem,4\n"), []string{"name", "count"}, 1},
		{"unapproved", ".csv", []byte("name,count\nItem,4\n"), nil, 0},
		{"headerless", ".csv", []byte("JaneDoe,Confidential\nJohnDoe,Private\n"), []string{"name", "count"}, 0},
		{"sensitive", ".csv", []byte("alice@example.test,12345\nbob@example.test,67890\n"), nil, 0},
		{"prose", ".csv", []byte("A confidential note in a single field\n"), []string{"name"}, 0},
		{"binary", ".tsv", []byte("name\tcount\n\x00\x01\xff"), []string{"name", "count"}, 0},
		{"nested", ".csv", compress([]byte("name,count\nItem,4\n")), []string{"name", "count"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			plain := "file" + tc.extension
			zipped := plain + ".gz"
			for name, content := range map[string][]byte{plain: tc.content, zipped: compress(tc.content)} {
				if err := os.WriteFile(filepath.Join(root, name), content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.Config{
				Sources: []config.Source{{Name: "source", Path: root}},
				Columns: map[string]config.Columns{plain: {Header: tc.header}, zipped: {Header: tc.header}},
			}
			keys, _ := ids.Derive(make([]byte, 32))
			records, err := inventory.Scan(cfg, keys)
			if err != nil || len(records) != 2 {
				t.Fatalf("scan returned %d files: %v", len(records), err)
			}
			state := pairing.State{Private: ed25519.NewKeyFromSeed(make([]byte, 32))}
			g, err := Open(t.TempDir(), cfg, state)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Ledger.Close()
			g.previous = records
			descriptions := make(map[string]wire.Description)
			for _, r := range records {
				op, body, err := g.Handle(t.Context(), wire.Instruction{Op: "describe", FileID: r.Phase1.FileID}, "listing", "listing")
				if err != nil || op != "description" {
					t.Fatalf("describe returned %s: %v", op, err)
				}
				d := body.(wire.Description)
				if d.SHA256 != inventory.SHAHex(r) || d.RowCount != tc.rows || tc.rows == 0 && len(d.Columns) != 0 {
					t.Fatalf("unexpected outbound description for %s: %+v", r.RelativePath, d)
				}
				d.SHA256, d.FileID = "", ""
				descriptions[r.RelativePath] = d
			}
			if !reflect.DeepEqual(descriptions[plain], descriptions[zipped]) {
				t.Fatalf("plain and gzip descriptions differ: %+v", descriptions)
			}
			if tc.rows != 0 {
				cols := descriptions[zipped].Columns
				if len(cols) != 2 || cols[0].Name != "name" || cols[1].Name != "count" {
					t.Fatalf("approved column names missing: %+v", cols)
				}
			}
		})
	}
}

func TestReceiptOutboxAckAndResume(t *testing.T) {
	dir := t.TempDir()
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	source := t.TempDir()
	c := config.Config{Sources: []config.Source{{Name: "one", Path: source}}}
	state := pairing.State{Private: key, Secret: make([]byte, 32)}
	g, err := Open(dir, c, state)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	receipt := wire.Receipt{Op: "receipt", OrderID: "22222222-2222-4222-8222-222222222222", FileID: "0123456789abcdef0123456789abcdef", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", JTIs: []string{}, Transmitted: []wire.Interval{}, Outcome: "in_progress", BlocksVerified: true, Seq: 1}
	token, err := wire.Sign("aim-receipt+jwt", "gateway", receipt, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.Ledger.DB.Exec(`INSERT INTO receipts_outbox(seq,body) VALUES(1,?)`, token); err != nil {
		t.Fatal(err)
	}
	if err = g.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := g.Ledger.PendingReceipts(ctx); err != nil || len(pending) != 0 {
		t.Fatalf("idle poll still walks audited receipts: %d %v", len(pending), err)
	}
	if err = g.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err := g.Log.Entries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("receipt appended more than once: %d %v", len(entries), err)
	}
	if bytes.Contains(entries[0].Body, []byte(token)) || !bytes.Contains(entries[0].Body, []byte(`"op":"receipt"`)) {
		t.Fatal("receipt audit body contains signature or lacks claims")
	}
	var sent any
	if err = g.Ledger.DB.QueryRow(`SELECT sent_at FROM receipts_outbox WHERE seq=1`).Scan(&sent); err != nil || sent != nil {
		t.Fatalf("delivered before ack: %v %v", sent, err)
	}
	if err = g.Delivered(ctx, entries[0]); err != nil {
		t.Fatal(err)
	}
	if err = g.Ledger.DB.QueryRow(`SELECT sent_at FROM receipts_outbox WHERE seq=1`).Scan(&sent); err != nil || sent == nil {
		t.Fatalf("ack did not deliver: %v %v", sent, err)
	}
	if err = g.Reconcile(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err = g.Ledger.DB.QueryRow(`SELECT sent_at FROM receipts_outbox WHERE seq=1`).Scan(&sent); err != nil || sent != nil {
		t.Fatalf("forged ack not corrected: %v %v", sent, err)
	}
	if err = g.Reconcile(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err = g.Ledger.DB.QueryRow(`SELECT sent_at FROM receipts_outbox WHERE seq=1`).Scan(&sent); err != nil || sent == nil {
		t.Fatalf("later resume did not deliver: %v %v", sent, err)
	}
	if err = g.Ledger.Close(); err != nil {
		t.Fatal(err)
	}
	// A crash after the audit append but before recording an ack cannot drop the receipt.
	g, err = Open(dir, c, state)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Ledger.Close()
	if err = g.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err = g.Log.Entries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("crash duplicated receipt: %d %v", len(entries), err)
	}
	if _, err = os.Stat(filepath.Join(dir, "audit", "000000.jsonl")); err != nil {
		t.Fatal(err)
	}
}

func TestOfferCrashAfterEffectBeforeSeenIsRetryable(t *testing.T) {
	dir := t.TempDir()
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	state := pairing.State{Private: key, Secret: make([]byte, 32)}
	g, err := Open(dir, config.Config{}, state)
	if err != nil {
		t.Fatal(err)
	}
	sha := sha256.Sum256(nil)
	fid := "0123456789abcdef0123456789abcdef"
	if err := g.Ledger.PutFile(t.Context(), inventory.Record{Phase1: inventory.Phase1{FileID: fid, Present: true}, SHA256: sha}); err != nil {
		t.Fatal(err)
	}
	i := wire.Instruction{Op: "offer", IID: "44444444-4444-4444-8444-444444444444", FileID: fid, SHA256: hex.EncodeToString(sha[:]), ListingVersionID: "33333333-3333-4333-8333-333333333333"}
	typ, body, err := g.Handle(t.Context(), i, "listing", "listing")
	if err != nil || typ != "offer_ack" || !body.(wire.OfferAck).Ready {
		t.Fatalf("first effect: %s %+v %v", typ, body, err)
	}
	if err := g.Ledger.Close(); err != nil {
		t.Fatal(err)
	}
	g, err = Open(dir, config.Config{}, state)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Ledger.Close()
	typ, body, err = g.Handle(t.Context(), i, "listing", "listing")
	if err != nil || typ != "offer_ack" || !body.(wire.OfferAck).Ready {
		t.Fatalf("replay after crash: %s %+v %v", typ, body, err)
	}
	if _, err = g.Log.Append(typ, body); err != nil {
		t.Fatal(err)
	}
	if _, err = g.Ledger.Seen(t.Context(), i.IID); err != nil {
		t.Fatal(err)
	}
	typ, _, err = g.Handle(t.Context(), i, "listing", "listing")
	if err != nil || typ != "" {
		t.Fatalf("completed replay was handled: %s %v", typ, err)
	}
}

func TestExistingVolumeBootstrapAndScanRotation(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))
	scan := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, 32))
	next := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, 32))
	gid := "11111111-1111-4111-8111-111111111111"
	dir := t.TempDir()
	state := pairing.State{Private: key, Secret: make([]byte, 32), Pins: pairing.Pins{GatewayID: gid, ListingKeys: []wire.Key{{KID: "listing", Alg: "EdDSA", Key: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}}}}
	g, e := Open(dir, config.Config{VerificationEnabled: true}, state)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Ledger.Close()
	if e = g.InitVerification("1.2.3"); e != nil {
		t.Fatal(e)
	}
	defer g.Verifier.Close()
	at := time.Now().Unix()
	claims := map[string]any{"op": "scan_spec", "variant": "key_bootstrap", "aud": gid, "iid": "88888888-8888-4888-8888-888888888888", "iat": at, "exp": at + 900, "keys": []wire.Key{{KID: "scan", Alg: "EdDSA", Key: base64.RawURLEncoding.EncodeToString(scan.Public().(ed25519.PublicKey))}}}
	token, _ := wire.Sign("aim-scan-key-bootstrap+jwt", "listing", claims, key)
	if e = g.VerificationControl(context.Background(), token); e != nil {
		t.Fatal(e)
	}
	if len(g.State.Pins.ScanSpecKeys) != 1 {
		t.Fatal("bootstrap not pinned")
	}
	if e = g.VerificationControl(context.Background(), token); e == nil {
		t.Fatal("bootstrap replaced pins")
	}
	i := wire.Instruction{Op: "key_rotation", Audience: gid, IID: "99999999-9999-4999-8999-999999999999", IssuedAt: at, Keys: []wire.Key{{KID: "next", Alg: "EdDSA", Key: base64.RawURLEncoding.EncodeToString(next.Public().(ed25519.PublicKey))}}}
	if _, _, e = g.Handle(context.Background(), i, "scan", "scan"); e != nil {
		t.Fatal(e)
	}
	if len(g.State.Pins.ScanSpecKeys) != 2 || g.State.Pins.KeyExpires["scan"] == "" {
		t.Fatal("rotation state")
	}
	if !strings.Contains(g.State.Pins.KeyExpires["scan"], "T") {
		t.Fatal("not persisted expiry")
	}
	g.State.Pins.KeyExpires["scan"] = time.Now().Add(-time.Second).Format(time.RFC3339Nano)
	if g.Verifier.ActivePins()["scan"] != nil || g.Verifier.Pins()["scan"] == nil {
		t.Fatal("historical key retention")
	}
}
