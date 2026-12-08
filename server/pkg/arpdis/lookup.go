// 仅支持 Darwin 和 Linux

package arpdis

import (
	"net"
	"os/exec"
	"strings"
)

func doLookup(ip net.IP) *Addr {
	err := doPing(ip.String())
	if err != nil {
		addr := &Addr{IP: net.IPv4(1, 2, 3, 4), Type: TypeUnreachable}
		copy(addr.IP, ip)
		return addr
	}

	return doArpShow(ip)
}

func doArpShow(ip net.IP) *Addr {
	cmd := exec.Command("ip", "n", "show", ip.String())
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	outS := strings.ReplaceAll(string(out), "  ", " ")
	outS = strings.TrimSpace(outS)
	arpArr := strings.Split(outS, " ")
	if len(arpArr) != 6 {
		return nil
	}
	mac, err := net.ParseMAC(arpArr[4])
	if err != nil {
		return nil
	}

	addr := &Addr{IP: net.IPv4(1, 2, 3, 4), HardwareAddr: mac}
	copy(addr.IP, ip)
	return addr
}
