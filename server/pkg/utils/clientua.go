package utils

import "strings"

const (
	UARemLinkClient  = "remlink-client"
	UAAnyConnect     = "anyconnect"
	UAOpenConnect    = "openconnect"
	UAOpenAnyConnect = "open anyconnect"
	UAAnyLink        = "anylink"
	UAToConnect      = "toconnect"
)

func IsRemLink(ua string) bool {
	return strings.Contains(ua, UARemLinkClient)
}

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
	return IsRemLink(ua) || IsAnyConnect(ua) || IsOpenConnect(ua) || IsAnyLink(ua) || IsToConnect(ua)
}
