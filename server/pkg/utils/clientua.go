package utils

import "strings"

const (
	UAAnyConnect     = "anyconnect"
	UAOpenConnect    = "openconnect"
	UAOpenAnyConnect = "open anyconnect"
	UAAnyLink        = "anylink"
	UAToConnect      = "toconnect"
)

func IsAnyConnect(ua string) bool {
	return strings.Contains(ua, UAAnyConnect)
}

func IsOpenConnect(ua string) bool {
	return strings.Contains(ua, UAOpenConnect)
}

func IsOpenAnyConnect(ua string) bool {
	return strings.Contains(ua, UAOpenAnyConnect)
}

func IsAnyLink(ua string) bool {
	return strings.Contains(ua, UAAnyLink)
}

func IsToConnect(ua string) bool {
	return strings.Contains(ua, UAToConnect)
}

func IsInternalBrowser(ua string) bool {
	return strings.Contains(ua, "AnyConnect")
}

func IsSupportedClient(ua string) bool {
	return IsAnyConnect(ua) || IsOpenConnect(ua) || IsAnyLink(ua) || IsToConnect(ua)
}
