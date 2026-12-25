package utils_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/pkg/utils"
)

func TestClientUA(t *testing.T) {
	ast := assert.New(t)

	ast.True(utils.IsRemLink("remlink-client Windows_amd64 1.2.0"))
	ast.False(utils.IsRemLink("cisco anyconnect vpn agent"))

	ast.True(utils.IsAnyConnect("cisco anyconnect vpn agent"))
	ast.False(utils.IsAnyConnect("OpenConnect v9.21 toconnect"))

	ast.True(utils.IsOpenConnect("openconnect toconnect windows_amd64 v1.9.1"))
	ast.False(utils.IsOpenConnect("cisco anyconnect vpn agent"))
	ast.True(utils.IsOpenAnyConnect("open anyconnect vpn"))

	ast.True(utils.IsAnyLink("anylink vpn agent"))
	ast.True(utils.IsToConnect("openconnect toconnect windows_amd64 v1.9.1"))
	ast.True(utils.IsToConnect("anyconnect toconnect/1.9.1 android_arm64 openconnect"))
	ast.False(utils.IsToConnect("OpenConnect v9.21"))

	ast.True(utils.IsInternalBrowser("Cisco AnyConnect"))
	ast.False(utils.IsInternalBrowser("OpenConnect toconnect"))

	ast.True(utils.IsSupportedClient("cisco anyconnect vpn agent"))
	ast.True(utils.IsSupportedClient("openconnect v9.21"))
	ast.True(utils.IsSupportedClient("open anyconnect vpn"))
	ast.True(utils.IsSupportedClient("anylink vpn agent"))
	ast.True(utils.IsSupportedClient("toconnect windows_amd64 v1.9.1"))
	ast.False(utils.IsSupportedClient("Mozilla/5.0 Chrome/126.0.0.0"))
}
