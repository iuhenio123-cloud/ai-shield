//go:build windows

package main

import (
	"context"
	"os"

	"golang.org/x/sys/windows/svc"

	"aishield/internal/shield"
)

func testPipeOrSocket(string) string { return `\\.\pipe\ru.burosvlv.aishield-test` }

type service struct{}

func (service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { Run(ctx, ""); close(done) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel() // щит закроет нейросети и выйдет: при следующей загрузке «окна» не будет
				<-done
				return false, 0
			}
		case <-done:
			return false, 1
		}
	}
}

// runAsService — запущены диспетчером служб Windows?
func runAsService() bool {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false
	}
	if err := svc.Run(shield.ServiceName, service{}); err != nil {
		os.Exit(1)
	}
	return true
}
