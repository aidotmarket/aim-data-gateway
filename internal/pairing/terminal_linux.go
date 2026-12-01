package pairing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

func ioctl(fd, command uintptr, term *syscall.Termios) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, command, uintptr(unsafe.Pointer(term)))
	return errno
}

const tcsetsf = 0x5404 // Linux TCSETSF restores attributes and discards unread input.

// PairTerminal requires a terminal even when the volume is already paired.
func PairTerminal(dir, version string, client *http.Client) error {
	var term syscall.Termios
	if ioctl(os.Stdin.Fd(), syscall.TCGETS, &term) != 0 {
		return errors.New("aim-gateway pair requires terminal input")
	}
	return Pair(context.Background(), dir, version, PairURL, client, readCode)
}

func readCode() (code []byte, err error) {
	fd := os.Stdin.Fd()
	in, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", fd), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, errors.New("cannot open pairing terminal")
	}
	defer in.Close()
	var saved syscall.Termios
	if ioctl(fd, syscall.TCGETS, &saved) != 0 {
		return nil, errors.New("cannot inspect pairing terminal")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	defer func() {
		if ioctl(fd, tcsetsf, &saved) != 0 || ctx.Err() != nil {
			clear(code)
			code, err = nil, errors.New("pairing terminal interrupted or could not be restored; run aim-gateway pair again")
		}
	}()
	masked := saved
	masked.Lflag = (masked.Lflag | syscall.ICANON) &^ (syscall.ECHO | syscall.ECHONL)
	if ioctl(fd, syscall.TCSETS, &masked) != 0 {
		return nil, errors.New("cannot hide pairing terminal input")
	}
	cancelRead := context.AfterFunc(ctx, func() { in.Close() })
	defer cancelRead()
	fmt.Fprint(os.Stderr, "Pairing code (input hidden): ")
	defer fmt.Fprintln(os.Stderr)
	var buf [129]byte
	defer clear(buf[:])
	n, err := in.Read(buf[:])
	if err != nil || ctx.Err() != nil || n == 0 || n > 128 || buf[n-1] != '\n' {
		return nil, errors.New("pairing input interrupted or too long; run aim-gateway pair again")
	}
	code = bytes.Map(func(r rune) rune {
		if bytes.ContainsRune([]byte("- \r\n\t"), r) {
			return -1
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		if !bytes.ContainsRune([]byte("0123456789ABCDEFGHJKMNPQRSTVWXYZ"), r) {
			return 0
		}
		return r
	}, buf[:n])
	if len(code) != 12 || bytes.IndexByte(code, 0) >= 0 {
		clear(code)
		return nil, errors.New("enter a 12-character pairing code")
	}
	return code, nil
}
