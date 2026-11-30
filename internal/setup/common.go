package setup

import (
	"fmt"
	"io"
	"time"

	"aishield/internal/shield"
)

// waitFirstCheck ждёт первую проверку службы и печатает итог: OPEN US / CLOSED причина / CHECKING.
func waitFirstCheck(p shield.Paths, w io.Writer) error {
	cl := shield.NewClient(shield.Dialer(p))
	for i := 0; i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		if s, err := cl.Status(); err == nil && s.Mode != shield.ModeChecking {
			switch s.Mode {
			case shield.ModeOpen:
				fmt.Fprintf(w, "OPEN %s\n", s.Country)
			case shield.ModePaused:
				fmt.Fprintln(w, "PAUSED")
			default:
				fmt.Fprintf(w, "CLOSED %s\n", s.Reason)
			}
			return nil
		}
	}
	fmt.Fprintln(w, "CHECKING")
	return nil
}
