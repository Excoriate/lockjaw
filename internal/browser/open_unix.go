//go:build !windows

package browser

import (
	"os"
	"runtime"
	"time"
)

// The desktop opener needs the user's desktop session, not the scanner's
// credentials or standard streams. Use a fixed executable and one argument.
func launch(address string) error {
	opener := "/usr/bin/xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "/usr/bin/open"
	}
	env := []string{"PATH=/usr/bin:/bin"}
	for _, key := range []string{"HOME", "USER", "LANG", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	p, err := os.StartProcess(opener, []string{opener, address}, &os.ProcAttr{Dir: "/", Env: env})
	if err != nil {
		return errOpen
	}
	// Some desktop environments keep the opener alive until the browser
	// closes. Bound the caller's wait without killing a user's browser.
	done := make(chan error, 1)
	go func() {
		state, err := p.Wait()
		if err != nil || !state.Success() {
			done <- errOpen
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		return errOpen
	}
}
