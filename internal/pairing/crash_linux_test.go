package pairing

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The subprocess simulates server state on an independent test directory. Its
// first POST creates a binding, and any recovery must prove that same identity.
func TestPairCrashChild(t *testing.T) {
	dir := os.Getenv("PAIR_CRASH_VOLUME")
	if dir == "" {
		return
	}
	// The syscall injection counter follows one tracee thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	backend := os.Getenv("PAIR_CRASH_BACKEND")
	binding := filepath.Join(backend, "binding")
	role := os.Getenv("PAIR_CRASH_ROLE")
	if role != "" {
		writeFile(t, filepath.Join(backend, role+"-started"), nil)
	}
	err := pairWith(t, dir, func(r *http.Request) (*http.Response, error) {
		recovery := strings.HasSuffix(r.URL.Path, "-recovery")
		id := request(t, r, dir, recovery)
		proof := []byte(fmt.Sprintf("%s:%x", id.ID, id.Key[32:]))
		if recovery {
			if role != "" {
				writeFile(t, filepath.Join(backend, role+"-recovered"), nil)
			}
			if _, err := os.Stat(binding); os.IsNotExist(err) {
				return reply(404, `{"error":{"code":"pairing_registration_absent"}}`), nil
			}
			if !bytes.Equal(readFile(t, binding), proof) {
				t.Fatal("saved identity differs from committed binding")
			}
			return pinsResponse(), nil
		}
		f, err := os.OpenFile(binding, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("attempted to create another server registration")
		}
		if _, err = f.Write(proof); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		if role == "winner" {
			waitForFile(t, filepath.Join(backend, "release"))
			return nil, errors.New("connection lost after server commit")
		}
		return pinsResponse(), nil
	}, func() ([]byte, error) {
		if role == "waiter" {
			t.Fatal("waiter asked for a pairing code")
		}
		return promptCode()
	})
	if role == "winner" && errors.Is(err, errRetry) {
		os.Exit(1)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func crashChild(t *testing.T, dir, backend, role string, prefix ...string) *exec.Cmd {
	t.Helper()
	args := append(prefix, os.Args[0], "-test.run=^TestPairCrashChild$")
	cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "PAIR_CRASH_VOLUME="+dir, "PAIR_CRASH_BACKEND="+backend, "PAIR_CRASH_ROLE="+role)
	return cmd
}

func TestPairCrashBoundaries(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace is needed for syscall-boundary process deaths")
	}
	cases := []struct {
		name, syscall string
		index         int
		identity      bool
		pins          bool
		marker        bool
		bound         bool
	}{
		{"identity file sync", "fsync", 1, false, false, false, false},
		{"identity rename", "renameat", 1, false, false, false, false},
		{"identity directory sync", "fsync", 2, true, false, false, false},
		{"pins file sync", "fsync", 3, true, false, false, true},
		{"pins rename", "renameat", 2, true, false, false, true},
		{"pins directory sync", "fsync", 4, true, true, false, true},
		{"marker file sync", "fsync", 5, true, true, false, true},
		{"marker rename", "renameat", 3, true, true, false, true},
		{"marker directory sync", "fsync", 6, true, true, true, true},
		// os.Remove tries unlinkat twice for each temp name after rename.
		{"after marker directory sync", "unlinkat", 5, true, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, backend := t.TempDir(), t.TempDir()
			inject := fmt.Sprintf("inject=%s:signal=SIGKILL:when=%d", tc.syscall, tc.index)
			cmd := crashChild(t, dir, backend, "", strace, "-f", "-qq", "-e", "trace=fsync,renameat,unlinkat", "-e", inject)
			out, err := cmd.CombinedOutput()
			if err == nil || !bytes.Contains(out, []byte("SIGKILL")) {
				t.Fatalf("did not kill child at %s: %v\n%s", tc.name, err, out)
			}
			for path, want := range map[string]bool{
				filepath.Join(dir, identityFile):  tc.identity,
				filepath.Join(dir, "pins.json"):   tc.pins,
				filepath.Join(dir, completeFile):  tc.marker,
				filepath.Join(backend, "binding"): tc.bound,
			} {
				if _, err := os.Stat(path); (err == nil) != want {
					t.Fatalf("unexpected presence of %s: %v\n%s", filepath.Base(path), err, out)
				}
			}
			path := filepath.Join(dir, identityFile)
			raw, _ := os.ReadFile(path)
			out, err = crashChild(t, dir, backend, "").CombinedOutput()
			if err != nil {
				t.Fatalf("restart failed: %v\n%s", err, out)
			}
			if tc.identity && !bytes.Equal(raw, readFile(t, path)) {
				t.Fatal("restart replaced the published identity")
			}
			id := savedIdentity(t, dir)
			if !bytes.Equal(readFile(t, filepath.Join(backend, "binding")), []byte(fmt.Sprintf("%s:%x", id.ID, id.Key[32:]))) {
				t.Fatal("final identity does not match server registration")
			}
			assertCompleted(t, dir, id)
		})
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", filepath.Base(path))
}

func TestPairConcurrentVolume(t *testing.T) {
	dir, backend := t.TempDir(), t.TempDir()
	winner := crashChild(t, dir, backend, "winner")
	waiter := crashChild(t, dir, backend, "waiter")
	var winnerOutput, waiterOutput bytes.Buffer
	winner.Stdout, winner.Stderr = &winnerOutput, &winnerOutput
	waiter.Stdout, waiter.Stderr = &waiterOutput, &waiterOutput
	for _, cmd := range []*exec.Cmd{winner, waiter} {
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
		})
		if cmd == winner {
			waitForFile(t, filepath.Join(backend, "binding"))
		}
	}
	waitForFile(t, filepath.Join(backend, "waiter-started"))
	path := filepath.Join(dir, identityFile)
	raw := readFile(t, path)
	// Give the waiter time to reach flock while the first process owns the volume.
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(backend, "waiter-recovered")); !os.IsNotExist(err) {
		t.Fatal("concurrent recovery bypassed the volume lock")
	}
	writeFile(t, filepath.Join(backend, "release"), nil)
	if err := winner.Wait(); err == nil || winner.ProcessState.ExitCode() != 1 {
		t.Fatalf("expected lost response: %v\n%s", err, winnerOutput.Bytes())
	}
	if err := waiter.Wait(); err != nil {
		t.Fatalf("waiter failed recovery: %v\n%s", err, waiterOutput.Bytes())
	}
	waitForFile(t, filepath.Join(backend, "waiter-recovered"))
	if !bytes.Equal(raw, readFile(t, path)) {
		t.Fatal("waiter changed winning identity")
	}
	assertCompleted(t, dir, savedIdentity(t, dir))
}
