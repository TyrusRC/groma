package creds

import (
	"context"
	"sync"
)

// CheckFunc probes one service with a bounded set of default credentials
// and stops at the first success. host/port name the target; attempts is
// the pair list to try (normally PairsFor(service)).
type CheckFunc func(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error)

// Checker describes one default-credential prober: the fingerprinted
// service names it handles, the well-known port of the service, and the
// check itself.
type Checker struct {
	Services    []string
	DefaultPort int
	Check       CheckFunc
}

var (
	registryMu sync.RWMutex
	registry   = map[string]Checker{}

	// Checkers maps a fingerprinted service name (as the native scanner
	// reports it) to its prober. It is kept in sync with the registry by
	// Register and exists for callers that predate the registry. A service
	// not present is simply skipped: not every protocol groma can
	// fingerprint has a check.
	Checkers = map[string]CheckFunc{}
)

// Register adds a checker under every name in c.Services, replacing any
// previous registration for that name. Checkers without services or a
// check function are ignored.
func Register(c Checker) {
	if len(c.Services) == 0 || c.Check == nil {
		return
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	for _, service := range c.Services {
		registry[service] = c
		Checkers[service] = c.Check
	}
}

// Lookup returns the checker registered for a service name.
func Lookup(service string) (Checker, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	c, ok := registry[service]
	return c, ok
}

func init() {
	Register(Checker{Services: []string{"ssh", "sftp"}, DefaultPort: 22, Check: CheckSSH})
	Register(Checker{Services: []string{"ftp"}, DefaultPort: 21, Check: CheckFTP})
	Register(Checker{Services: []string{"postgres", "postgresql"}, DefaultPort: 5432, Check: CheckPostgres})
	Register(Checker{Services: []string{"mysql", "mariadb"}, DefaultPort: 3306, Check: CheckMySQL})
	Register(Checker{Services: []string{"redis"}, DefaultPort: 6379, Check: CheckRedis})
	Register(Checker{Services: []string{"mongodb"}, DefaultPort: 27017, Check: CheckMongoDB})
	Register(Checker{Services: []string{"mssql"}, DefaultPort: 1433, Check: CheckMSSQL})
	Register(Checker{Services: []string{"telnet"}, DefaultPort: 23, Check: CheckTelnet})
	Register(Checker{Services: []string{"smtp"}, DefaultPort: 25, Check: CheckSMTP})
	Register(Checker{Services: []string{"memcached"}, DefaultPort: 11211, Check: CheckMemcached})
	Register(Checker{Services: []string{"snmp"}, DefaultPort: 161, Check: CheckSNMP})
	Register(Checker{Services: []string{"vnc"}, DefaultPort: 5900, Check: CheckVNC})
	Register(Checker{Services: []string{"ldap"}, DefaultPort: 389, Check: CheckLDAP})

	httpServicePorts := map[string]int{
		"elasticsearch": 9200, "couchdb": 5984, "tomcat": 8080, "jenkins": 8080,
		"grafana": 3000, "rabbitmq": 15672, "docker": 2375, "kubernetes": 6443,
		"consul": 8500, "minio": 9000, "portainer": 9000, "traefik": 8080,
		"prometheus": 9090, "harbor": 80, "argocd": 443, "gitea": 3000,
		"jupyter": 8888, "ollama": 11434, "chromadb": 8000, "qdrant": 6333,
		"airflow": 8080, "metabase": 3000, "n8n": 5678, "mlflow": 5000,
		"weaviate": 8080, "keycloak": 8080, "neo4j": 7474, "influxdb": 8086,
	}
	for service, port := range httpServicePorts {
		Register(Checker{Services: []string{service}, DefaultPort: port, Check: CheckHTTPService(service)})
	}
}
