package pairing

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const promptText = "Pairing code (input hidden): "

func openPTY(t *testing.T) (master, slave *os.File, term syscall.Termios) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	var number, unlock uint32
	for _, req := range []struct {
		command uintptr
		value   *uint32
	}{{syscall.TIOCSPTLCK, &unlock}, {syscall.TIOCGPTN, &number}} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), req.command, uintptr(unsafe.Pointer(req.value))); errno != 0 {
			t.Fatal(errno)
		}
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	if e := ioctl(slave.Fd(), syscall.TCGETS, &term); e != 0 {
		t.Fatal(e)
	}
	term.Lflag |= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG
	if e := ioctl(slave.Fd(), syscall.TCSETS, &term); e != 0 {
		t.Fatal(e)
	}
	return master, slave, term
}

func TestPairPTY(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		signal      syscall.Signal
		wantSuccess bool
	}{
		{name: "grouped", input: "01 23-45\t67-89ab", wantSuccess: true},
		{name: "invalid symbol", input: testCode + "I"},
		{name: "missing character", input: testCode[:11]},
		{name: "oversized", input: strings.Repeat("A", 200)},
		{name: "interrupt", signal: syscall.SIGINT},
		{name: "terminate", input: testCode[:8], signal: syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			master, slave, initial := openPTY(t)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPairPTYChild$")
			cmd.Env = append(os.Environ(), "PAIR_PTY_CHILD="+dir)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cmd.Process.Kill()
				cmd.Wait()
			})
			if err := master.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(master)
			got := make([]byte, len(promptText))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != promptText {
				t.Fatalf("expected masked prompt: %q, %v", got, err)
			}
			var masked syscall.Termios
			if e := ioctl(slave.Fd(), syscall.TCGETS, &masked); e != 0 || masked.Lflag&(syscall.ECHO|syscall.ECHONL) != 0 {
				t.Fatalf("echo not disabled at prompt: %v", e)
			}
			switch tc.signal {
			case syscall.SIGINT:
				if _, err := master.Write([]byte{initial.Cc[syscall.VINTR]}); err != nil {
					t.Fatal(err)
				}
			case syscall.SIGTERM:
				if _, err := io.WriteString(master, tc.input); err != nil {
					t.Fatal(err)
				}
				if err := cmd.Process.Signal(tc.signal); err != nil {
					t.Fatal(err)
				}
			default:
				if _, err := io.WriteString(master, tc.input+"\n"); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if (err == nil) != tc.wantSuccess {
					t.Fatalf("unexpected prompt result: %v", err)
				}
				if !tc.wantSuccess && (!cmd.ProcessState.Exited() || cmd.ProcessState.ExitCode() != 1) {
					t.Fatal("prompt did not exit cleanly with status 1")
				}
			case <-time.After(10 * time.Second):
				cmd.Process.Kill()
				<-done
				t.Fatal("terminal command did not exit")
			}
			var restored syscall.Termios
			if e := ioctl(slave.Fd(), syscall.TCGETS, &restored); e != 0 || restored != initial {
				t.Fatalf("terminal attributes not restored: %v", e)
			}
			if tc.name == "oversized" || tc.signal == syscall.SIGTERM {
				const marker = "fresh input\n"
				next, err := os.OpenFile(slave.Name(), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err := next.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
					next.Close()
					t.Fatal(err)
				}
				if _, err := io.WriteString(master, marker); err != nil {
					next.Close()
					t.Fatal(err)
				}
				line, err := bufio.NewReader(next).ReadString('\n')
				next.Close()
				if err != nil || line != marker {
					t.Fatalf("next terminal reader got %q; want %q (read error: %v)", line, marker, err)
				}
			}
			slave.Close()
			output, _ := io.ReadAll(br)
			if bytes.Contains(output, []byte(testCode)) || (tc.input != "" && bytes.Contains(output, []byte(tc.input))) {
				t.Fatal("pairing code appeared in terminal output")
			}
			if _, err := os.Stat(filepath.Join(dir, completeFile)); (err == nil) != tc.wantSuccess {
				t.Fatalf("unexpected marker state: %v", err)
			}
		})
	}
}

func TestPairPTYChild(t *testing.T) {
	dir := os.Getenv("PAIR_PTY_CHILD")
	if dir == "" {
		return
	}
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		request(t, r, dir, false)
		return pinsResponse(), nil
	})}
	if err := PairTerminal(dir, "1.0.0", client); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
