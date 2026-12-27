//go:build !linux

package tun

import "github.com/sagernet/sing-tun"

func prepareLinuxTUNIPv6(_ tun.Options) (string, uint16, error) {
	return "", 0, nil
}

func cleanupLinuxPrecreatedTUN(_ string, _ uint16) {}
