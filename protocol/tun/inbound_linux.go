//go:build linux

package tun

import (
	"os"
	"strings"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

const linuxTUNDevicePath = "/dev/net/tun"

// prepareLinuxTUNIPv6 在宿主设置了 default.disable_ipv6=1 但全局未禁用 IPv6（all.disable_ipv6!=1）时，
// 预先创建目标 TUN 并仅对该网卡自身写入 disable_ipv6=0，避免改动全局 sysctl 或其他接口（如 tailscale0）。
func prepareLinuxTUNIPv6(tunOptions tun.Options) (string, uint16, error) {
	if len(tunOptions.Inet6Address) == 0 || tunOptions.FileDescriptor != 0 || tunOptions.Name == "" {
		return "", 0, nil
	}
	if !isSysctlOne("/proc/sys/net/ipv6/conf/default/disable_ipv6") {
		return "", 0, nil
	}
	if isSysctlOne("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
		return "", 0, nil
	}

	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if tunOptions.GSO {
		flags |= unix.IFF_VNET_HDR
	}

	fd, err := unix.Open(linuxTUNDevicePath, unix.O_RDWR, 0)
	if err != nil {
		return "", 0, err
	}
	ifr, err := unix.NewIfreq(tunOptions.Name)
	if err != nil {
		_ = unix.Close(fd)
		return "", 0, err
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return "", 0, err
	}
	// 先设为持久态再关闭预创建 fd，确保 sing-tun 随后 attach 同名接口时 disable_ipv6=0 已生效。
	if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		_ = unix.Close(fd)
		return "", 0, err
	}
	if err := unix.Close(fd); err != nil {
		cleanupLinuxPrecreatedTUN(tunOptions.Name, flags)
		return "", 0, err
	}

	sysctlPath := "/proc/sys/net/ipv6/conf/" + tunOptions.Name + "/disable_ipv6"
	if err := os.WriteFile(sysctlPath, []byte("0\n"), 0o644); err != nil {
		cleanupLinuxPrecreatedTUN(tunOptions.Name, flags)
		return "", 0, err
	}
	return tunOptions.Name, flags, nil
}

// cleanupLinuxPrecreatedTUN 解除预创建网卡的持久态，使 Core 关闭或启动失败时由内核自动回收。
func cleanupLinuxPrecreatedTUN(name string, flags uint16) {
	if name == "" {
		return
	}
	fd, err := unix.Open(linuxTUNDevicePath, unix.O_RDWR, 0)
	if err != nil {
		return
	}
	defer func() {
		_ = unix.Close(fd)
	}()
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return
	}
	_ = unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 0)
}

func isSysctlOne(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "1"
}
