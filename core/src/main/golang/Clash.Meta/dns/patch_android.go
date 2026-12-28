//go:build android

package dns

import (
	"sync"

	"github.com/metacubex/mihomo/component/resolver"
)

var (
	systemResolverMu sync.RWMutex
	systemResolver   []dnsClient
)

func FlushCacheWithDefaultResolver() {
	resolver.ClearCache()
	resolver.ResetConnection()
}

func UpdateSystemDNS(addr []string) {
	var clients []dnsClient
	if len(addr) != 0 {
		ns := make([]NameServer, 0, len(addr))
		for _, d := range addr {
			ns = append(ns, NameServer{Addr: d})
		}
		clients = transform(ns, nil)
	}
	systemResolverMu.Lock()
	systemResolver = clients
	systemResolverMu.Unlock()
}

func (c *systemClient) getDnsClients() ([]dnsClient, error) {
	systemResolverMu.RLock()
	clients := systemResolver
	systemResolverMu.RUnlock()
	return clients, nil
}

func (c *systemClient) ResetConnection() {
	systemResolverMu.RLock()
	clients := make([]dnsClient, len(systemResolver))
	copy(clients, systemResolver)
	systemResolverMu.RUnlock()
	for _, r := range clients {
		r.ResetConnection()
	}
}
