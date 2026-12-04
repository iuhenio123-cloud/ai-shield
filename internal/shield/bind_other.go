//go:build !darwin && !windows

package shield

import "syscall"

func bindIface(int, bool) func(network, address string, c syscall.RawConn) error { return nil }

const canBind = false
