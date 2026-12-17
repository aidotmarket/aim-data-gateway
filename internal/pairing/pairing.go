package pairing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

const PairURL = "https://api.ai.market/api/v1/gateway-channel/pair"

type Pins struct {
	GatewayID      string            `json:"gateway_id"`
	PermissionKeys []wire.Key        `json:"permission_keys"`
	ScanSpecKeys   []wire.Key        `json:"scan_spec_keys,omitempty"`
	ListingKeys    []wire.Key        `json:"listing_keys"`
	MinimumVersion string            `json:"minimum_version"`
	CanaryHost     string            `json:"canary_host"`
	CanaryZone     string            `json:"canary_zone"`
	KeyExpires     map[string]string `json:"key_expires,omitempty"`
}

type State struct {
	Private ed25519.PrivateKey
	Secret  []byte
	Pins    Pins
}

const identityFile = "pairing-identity.json"
const completeFile = ".pairing-complete"
const lockFile = ".pairing.lock"

var errUnpaired = errors.New("gateway is not paired; run aim-gateway pair")
var errRetry = errors.New("pairing could not be confirmed; retry aim-gateway pair in a minute using the same volume")

type identity struct {
	Schema int                `json:"schema_version"`
	ID     string             `json:"pair_request_id"`
	Key    ed25519.PrivateKey `json:"private_key_b64"`
	Secret []byte             `json:"volume_secret_b64"`
}

// Pair serializes registration and recovery. The prompt runs only when a code is needed.
func Pair(ctx context.Context, dir, version, url string, client *http.Client, prompt func() ([]byte, error)) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	d, err := openDirectory(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Chmod(0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if info, e := lock.Stat(); e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("invalid pairing lock file")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	id, pins, err := readState(d)
	if err != nil && err != errUnpaired {
		return err
	}
	fresh := id.ID == "" && pins.GatewayID == ""
	if fresh {
		id = newIdentity()
		err = save(d, identityFile, id)
	} else {
		// Complete any directory sync interrupted by a previous process exit.
		err = d.Sync()
	}
	defer clear(id.Key)
	defer clear(id.Secret)
	if err != nil {
		return err
	}
	if pins.GatewayID != "" {
		fmt.Println("Already paired")
		return nil
	}
	public := hex.EncodeToString(id.Key.Public().(ed25519.PublicKey))
	body := map[string]any{"pair_request_id": id.ID, "gateway_public_key": public}
	if !fresh {
		body["op"], body["ts"] = "pair_recovery_v1", time.Now().Unix()
		proof, _ := wire.Canonical(body) // The proof contains only strings and an int64.
		delete(body, "op")
		body["signature"] = hex.EncodeToString(ed25519.Sign(id.Key, proof))
		if pins, err := post(ctx, client, url+"-recovery", body); err != errUnpaired {
			return finish(d, pins, err)
		}
		delete(body, "ts")
		delete(body, "signature")
	}
	code, err := prompt()
	if err != nil {
		return err
	}
	defer clear(code)
	body["code"], body["version"] = string(code), version
	pins, err = post(ctx, client, url, body)
	return finish(d, pins, err)
}

func newIdentity() identity {
	_, key, _ := ed25519.GenerateKey(nil)
	var uuid [16]byte
	secret := make([]byte, 32)
	rand.Read(secret)
	rand.Read(uuid[:])
	uuid[6] = uuid[6]&15 | 64
	uuid[8] = uuid[8]&63 | 128
	return identity{1, fmt.Sprintf("%x-%x-%x-%x-%x", uuid[:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:]), key, secret}
}

func post(ctx context.Context, client *http.Client, url string, body map[string]any) (Pins, error) {
	var reply struct {
		Pins
		Error struct{ Code string }
	}
	raw, _ := json.Marshal(body) // Request fields use supported scalar types.
	defer clear(raw)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(raw)))
	if err != nil {
		return Pins{}, errRetry
	}
	req.Header.Set("Content-Type", "application/json")
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := copyClient.Do(req)
	if err != nil {
		return Pins{}, errRetry
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	defer clear(b)
	if err == nil && len(b) < 1<<20 && json.Unmarshal(b, &reply) == nil {
		if response.StatusCode == http.StatusOK && validPins(reply.Pins) {
			return reply.Pins, nil
		}
		if response.StatusCode == http.StatusNotFound && body["signature"] != nil && reply.Error.Code == "pairing_registration_absent" {
			return Pins{}, errUnpaired
		}
		if body["signature"] == nil && response.StatusCode >= 400 && response.StatusCode < 500 &&
			response.StatusCode != http.StatusRequestTimeout && response.StatusCode != http.StatusTooManyRequests {
			switch reply.Error.Code {
			case "invalid_pairing_code":
				return Pins{}, errors.New("pairing rejected: check your pairing code")
			case "pairing_code_expired":
				return Pins{}, errors.New("pairing code expired: create a new pairing attempt in the dashboard")
			case "pairing_creation_retired":
				return Pins{}, errors.New("pairing attempt retired: create a new pairing attempt in the dashboard")
			}
		}
	}
	return Pins{}, fmt.Errorf("HTTP %d: %w", response.StatusCode, errRetry)
}

func validPins(p Pins) bool {
	return wire.ValidUUID(p.GatewayID) && len(p.PermissionKeys) > 0 && len(p.ListingKeys) > 0 &&
		p.MinimumVersion != "" && p.CanaryHost != "" && p.CanaryZone != "" &&
		wire.ValidateKeySet(p.PermissionKeys, p.ListingKeys, p.ScanSpecKeys) == nil
}

func finish(d *os.File, pins Pins, err error) error {
	if err != nil {
		return err
	}
	if err = save(d, "pins.json", pins); err == nil {
		err = save(d, completeFile, "paired")
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errRetry, err)
	}
	return nil
}

func save(dir *os.File, name string, value any) error {
	// CreateTemp opens an exclusive 0600 file. A restart ignores abandoned temporaries.
	f, err := os.CreateTemp(dir.Name(), "."+name+"-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(value); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir.Name(), name)); err != nil {
		return err
	}
	return dir.Sync()
}

func openDirectory(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(dir), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}

func SavePins(dir string, pins Pins) error {
	d, err := openDirectory(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return save(d, "pins.json", pins)
}

func Load(dir string) (State, error) { return ReadOnlyState(dir) }

func ReadOnlyState(dir string) (State, error) {
	d, err := openDirectory(dir)
	switch {
	case os.IsNotExist(err):
		return State{}, errUnpaired
	case err != nil:
		return State{}, err
	}
	defer d.Close()
	id, pins, err := readState(d)
	if err != nil {
		clear(id.Key)
		clear(id.Secret)
		return State{}, err
	}
	return State{id.Key, id.Secret, pins}, nil
}

func readState(d *os.File) (id identity, pins Pins, err error) {
	entries, err := d.ReadDir(-1)
	if err != nil {
		return id, pins, err
	}
	files := make(map[string]bool)
	other, completionTemp := false, false
	for _, entry := range entries {
		switch name := entry.Name(); name {
		case identityFile, completeFile, "identity.key", "secret.bin", "pins.json", lockFile:
			if !entry.Type().IsRegular() {
				return id, pins, fmt.Errorf("invalid pairing state file %s", name)
			}
			files[name] = true
		default:
			if entry.Type().IsRegular() && (strings.HasPrefix(name, ".pins.json-") || strings.HasPrefix(name, "."+completeFile+"-")) {
				completionTemp = true
				continue
			}
			other = other || !entry.Type().IsRegular() || !strings.HasPrefix(name, "."+identityFile+"-")
		}
	}
	switch {
	case !files[completeFile] && (other || files["identity.key"] || files["secret.bin"] || ((files["pins.json"] || completionTemp) && !files[identityFile])):
		return id, pins, errors.New("incomplete gateway state; restore the completed volume")
	case files[identityFile]:
		b, e := os.ReadFile(filepath.Join(d.Name(), identityFile))
		defer clear(b)
		if e != nil || json.Unmarshal(b, &id) != nil || id.Schema != 1 || !wire.ValidUUID(id.ID) || id.ID[14] != '4' ||
			!strings.ContainsRune("89ab", rune(id.ID[19])) || len(id.Key) != ed25519.PrivateKeySize || len(id.Secret) != 32 {
			return identity{}, pins, errors.New("invalid saved pairing identity")
		}
	case files[completeFile]:
		id.Key, err = os.ReadFile(filepath.Join(d.Name(), "identity.key"))
		if err == nil {
			id.Secret, err = os.ReadFile(filepath.Join(d.Name(), "secret.bin"))
		}
		if err != nil || len(id.Key) != ed25519.PrivateKeySize || len(id.Secret) != 32 {
			return identity{}, pins, errors.New("invalid completed pairing identity")
		}
	}
	if !files[completeFile] {
		return id, pins, errUnpaired
	}
	b, err := os.ReadFile(filepath.Join(d.Name(), "pins.json"))
	if err != nil || json.Unmarshal(b, &pins) != nil || !validPins(pins) {
		return identity{}, Pins{}, errors.New("invalid completed pairing pins")
	}
	return id, pins, nil
}
