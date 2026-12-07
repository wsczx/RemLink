package tunnel

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func sysctlGet(key string) (string, error) {
	b, err := os.ReadFile("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func sysctlSet(key, value string) error {
	return os.WriteFile("/proc/sys/"+strings.ReplaceAll(key, ".", "/"), []byte(value), 0644)
}

// 开启并确认 IPv4 转发
func EnableIPv4Forwarding() error {
	_ = sysctlSet("net.ipv4.ip_forward", "1")
	val, err := sysctlGet("net.ipv4.ip_forward")
	if err != nil {
		return fmt.Errorf("读取 IP 转发状态失败: %w", err)
	}
	if val != "1" {
		return errors.New("请执行 sysctl -w net.ipv4.ip_forward=1 开启IP转发")
	}
	return nil
}

// 开启全局 IPv6 与主网卡 RA 接收
func EnableIPv6Forwarding(master string) error {
	_ = sysctlSet("net.ipv6.conf.all.disable_ipv6", "0")
	_ = sysctlSet("net.ipv6.conf.default.disable_ipv6", "0")
	if master != "" {
		_ = sysctlSet("net.ipv6.conf."+master+".disable_ipv6", "0")
		_ = sysctlSet("net.ipv6.conf."+master+".accept_ra", "2")
	}
	_ = sysctlSet("net.ipv6.conf.default.forwarding", "1")
	_ = sysctlSet("net.ipv6.conf.all.forwarding", "1")
	val, err := sysctlGet("net.ipv6.conf.all.forwarding")
	if err != nil {
		return fmt.Errorf("读取 IPv6 转发状态失败: %w", err)
	}
	if val != "1" {
		return errors.New("请执行 sysctl -w net.ipv6.conf.all.forwarding=1 开启IPv6转发")
	}
	return nil
}

// 关闭指定接口的 IPv6
func DisableIPv6(dev string) error {
	return sysctlSet("net.ipv6.conf."+dev+".disable_ipv6", "1")
}

// 开启指定接口的 IPv6
func EnableIPv6(dev string) error {
	return sysctlSet("net.ipv6.conf."+dev+".disable_ipv6", "0")
}

// 开启指定接口的 IPv6 转发
func EnableInterfaceIPv6Forwarding(dev string) error {
	return sysctlSet("net.ipv6.conf."+dev+".forwarding", "1")
}

// 设置指定接口的 IPv6 RA 接收模式
func SetAcceptRA(dev, value string) error {
	return sysctlSet("net.ipv6.conf."+dev+".accept_ra", value)
}
