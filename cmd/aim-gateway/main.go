package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "github.com/aidotmarket/aim-data-gateway/internal/builddeps"
	"github.com/aidotmarket/aim-data-gateway/internal/channel"
	"github.com/aidotmarket/aim-data-gateway/internal/config"
	"github.com/aidotmarket/aim-data-gateway/internal/gateway"
	"github.com/aidotmarket/aim-data-gateway/internal/ids"
	"github.com/aidotmarket/aim-data-gateway/internal/inventory"
	"github.com/aidotmarket/aim-data-gateway/internal/ledger"
	"github.com/aidotmarket/aim-data-gateway/internal/pairing"
	"github.com/aidotmarket/aim-data-gateway/internal/profile"
	"github.com/aidotmarket/aim-data-gateway/internal/selfcheck"
	verifier "github.com/aidotmarket/aim-data-gateway/internal/verification"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

var version = "0.0.0-dev"

func main() {
	if e := execute(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func execute(args []string) error {
	if len(args) == 0 {
		args = []string{"run"}
	}
	if args[0] == "version" {
		if len(args) != 1 {
			return errors.New("usage: aim-gateway version")
		}
		fmt.Println(version)
		return nil
	}
	if args[0] == "healthcheck" && len(args) == 1 {
		client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
		response, err := client.Get("http://127.0.0.1:8081/healthz")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("healthcheck: HTTP %d", response.StatusCode)
		}
		return nil
	}
	cmd := args[0]
	if cmd != "run" && cmd != "pair" && cmd != "preview" && cmd != "approve" {
		return errors.New("usage: aim-gateway [run|pair|preview <file-id>|approve <file-id>|healthcheck|version]")
	}
	if _, present := os.LookupEnv("AIM_PAIRING_CODE"); cmd == "run" && present {
		return errors.New("pairing now uses aim-gateway pair. Remove AIM_PAIRING_CODE from the environment before running aim-gateway run")
	}
	verifyPreview := cmd == "preview" && len(args) >= 3 && args[1] == "--verify"
	if verifyPreview {
		if len(args) != 3 && (len(args) != 5 || args[3] != "--spec-id") {
			return errors.New("usage: preview --verify <file-id> [--spec-id <id>]")
		}
	} else if (cmd == "run" || cmd == "pair") && len(args) != 1 || (cmd == "preview" || cmd == "approve") && len(args) != 2 {
		return errors.New("invalid arguments")
	}
	if cmd == "run" {
		if err := selfcheck.Run(); err != nil {
			return err
		}
	}
	c, e := config.Load(cmp.Or(os.Getenv("AIM_GATEWAY_CONFIG"), "/config/gateway.toml"))
	if e != nil {
		return e
	}
	if cmd == "approve" {
		if !c.OfferRequiresLocalApproval {
			fmt.Println("local approval is not required")
			return nil
		}
		state, err := pairing.Load(gateway.StateDir())
		if err != nil {
			return err
		}
		l, err := ledger.OpenForApproval(filepath.Join(gateway.StateDir(), "gateway.db"), state.Private, "gateway")
		if err != nil {
			return err
		}
		defer l.Close()
		rows, err := l.DB.QueryContext(context.Background(), `SELECT o.sha256,o.lvid,f.relative_path FROM offers o JOIN files f ON f.fid=o.fid WHERE o.fid=? AND o.state='offered' AND o.approved_locally_at IS NULL`, args[1])
		if err != nil {
			return err
		}
		type pending struct{ sha, lvid, path string }
		var offers []pending
		for rows.Next() {
			var offer pending
			if err = rows.Scan(&offer.sha, &offer.lvid, &offer.path); err != nil {
				break
			}
			offers = append(offers, offer)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return err
		}
		if len(offers) == 0 {
			return errors.New("no pending offers for file-id")
		}
		for _, offer := range offers {
			if err = l.Approve(context.Background(), args[1], offer.sha, offer.lvid); err != nil {
				return err
			}
			fmt.Printf("fid=%s listing_version_id=%s sha256=%s relative_path=%s\n", args[1], offer.lvid, offer.sha, offer.path)
		}
		return nil
	}
	if cmd == "pair" {
		client := http.DefaultClient
		if c.Egress.ConnectProxy != "" {
			client = channel.ProxyClient(c.Egress.ConnectProxy)
		}
		return pairing.PairTerminal(gateway.StateDir(), version, client)
	}
	if cmd == "run" {
		dir := gateway.StateDir()
		state, err := pairing.Load(dir)
		if err != nil {
			return err
		}
		g, err := gateway.Open(dir, c, state)
		if err != nil {
			return err
		}
		defer g.Ledger.Close()
		return g.Run(context.Background(), version)
	}
	if verifyPreview {
		dir := gateway.StateDir()
		state, err := pairing.ReadOnlyState(dir)
		if err != nil {
			return err
		}
		l, err := ledger.OpenVerificationPreview(filepath.Join(dir, "gateway.db"))
		if err != nil {
			return errors.New(verifier.Guidance)
		}
		defer l.Close()
		k, err := verifier.LoadPreviewKeys(dir)
		if err != nil {
			return errors.New(verifier.Guidance)
		}
		pins := map[string]ed25519.PublicKey{}
		for _, p := range state.Pins.ScanSpecKeys {
			b, e := base64.RawURLEncoding.DecodeString(p.Key)
			if e != nil || len(b) != 32 {
				return wire.ErrVerification
			}
			pins[p.KID] = b
		}
		r := verifier.Runner{Ledger: l, Keys: k, GatewayID: state.Pins.GatewayID, Version: version, Config: func() config.Config { return c }, Pins: func() map[string]ed25519.PublicKey { return pins }}
		id := ""
		if len(args) == 5 {
			id = args[4]
		}
		raw, err := r.Preview(context.Background(), args[2], id)
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	var secret []byte
	if secretPath := os.Getenv("AIM_GATEWAY_SECRET"); secretPath != "" {
		secret, e = os.ReadFile(secretPath)
	} else {
		var state pairing.State
		state, e = pairing.ReadOnlyState(gateway.StateDir())
		secret = state.Secret
	}
	if e != nil {
		return e
	}
	keys, e := ids.Derive(secret)
	if e != nil {
		return e
	}
	records, e := inventory.Scan(c, keys)
	if e != nil {
		return e
	}
	for _, r := range records {
		if r.Phase1.FileID == args[1] {
			d, e := profile.File(r, c.ColumnRule(r.Source, r.RelativePath))
			if e != nil {
				return e
			}
			body := wire.Description{FileID: r.Phase1.FileID, SHA256: d.SHA256, RowCount: d.RowCount, Columns: make([]wire.Column, 0, len(d.Columns))}
			for _, col := range d.Columns {
				body.Columns = append(body.Columns, wire.Column{Name: col.Name, Type: col.Type, NullRatePct: col.NullRatePct, DistinctBucket: col.DistinctBucket})
			}
			out := struct {
				Phase1 inventory.Phase1 `json:"phase_1"`
				Phase2 wire.Description `json:"phase_2"`
			}{r.Phase1, body}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
	}
	return errors.New("file_id not found")
}
