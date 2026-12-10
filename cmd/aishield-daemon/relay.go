package main

import "aishield/internal/shield"

func setupRelay(e *shield.Engine) (func(), error) {
	r, close, err := shield.StartTLSRelay(e.Hosts.Domains)
	e.Relay = r
	if err == nil {
		e.Checker = shield.TunnelChecker{Checker: e.Checker}
	}
	return close, err
}
