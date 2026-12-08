package base

import "os"

const inContainerKey = "REMLINK_IN_CONTAINER"

type Host struct {
	InContainer bool
}

func NewHost() *Host {
	return &Host{InContainer: os.Getenv(inContainerKey) == "on"}
}

var host *Host

func HostInfo() *Host {
	if host == nil {
		host = NewHost()
	}
	return host
}

func InContainer() bool {
	return HostInfo().InContainer
}
