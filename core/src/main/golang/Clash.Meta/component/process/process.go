package process

import (
	"errors"
	"net/netip"
	"sync/atomic"

	C "github.com/metacubex/mihomo/constant"
)

var (
	ErrInvalidNetwork     = errors.New("invalid network")
	ErrPlatformNotSupport = errors.New("not support on this platform")
	ErrNotFound           = errors.New("process not found")
)

const (
	TCP = "tcp"
	UDP = "udp"
)

func FindProcessName(network string, srcIP netip.Addr, srcPort int) (uint32, string, error) {
	return findProcessName(network, srcIP, srcPort)
}

type PackageNameResolver func(metadata *C.Metadata) (string, error)

// DefaultPackageNameResolver
// never change type traits because it's used in CFMA
var defaultPackageNameResolver atomic.Pointer[PackageNameResolver]

func SetDefaultPackageNameResolver(resolver PackageNameResolver) {
	if resolver == nil {
		defaultPackageNameResolver.Store(nil)
		return
	}
	defaultPackageNameResolver.Store(&resolver)
}

func GetDefaultPackageNameResolver() PackageNameResolver {
	if p := defaultPackageNameResolver.Load(); p != nil {
		return *p
	}
	return nil
}

func FindPackageName(metadata *C.Metadata) (string, error) {
	if resolver := GetDefaultPackageNameResolver(); resolver != nil {
		return resolver(metadata)
	}
	return "", ErrPlatformNotSupport
}
