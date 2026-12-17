package cloudverification

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

var (
	ErrRefused = errors.New("verification_refused")
	Identifier = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	UUID       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	Hex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Audit interface {
	Event(context.Context, string, string) error
}

// Logs writes bounded audit records to stdout. A successful local write is
// required before reads; downstream log shipping is managed by the runtime.
type Logs struct {
	Output io.Writer
}

func (l Logs) Event(ctx context.Context, event, hash string) error {
	switch event {
	case "received", "accepted", "refused", "committed", "reported", "interrupted", "expired", "key_rotation", "tls_pin_mismatch":
	default:
		return ErrRefused
	}
	if ctx.Err() != nil || l.Output == nil || !Hex64.MatchString(hash) {
		return ErrRefused
	}
	msg, err := json.Marshal(map[string]string{"event": event, "hash": hash})
	if err != nil {
		return ErrRefused
	}
	msg = append(msg, '\n')
	n, err := l.Output.Write(msg)
	if err != nil || n != len(msg) {
		return ErrRefused
	}
	return nil
}
