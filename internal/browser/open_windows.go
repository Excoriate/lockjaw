package browser

import "golang.org/x/sys/windows"

func launch(address string) error {
	target, err := windows.UTF16PtrFromString(address)
	if err != nil || windows.ShellExecute(0, nil, target, nil, nil, windows.SW_SHOWNORMAL) != nil {
		return errOpen
	}
	return nil
}
