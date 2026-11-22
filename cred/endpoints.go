package cred

import (
	"net/url"
	"strings"
)

// EgressEndpoints returns the DNS hostnames a connected source must be able to
// reach for the credential plane to work. The kernel egress floor defaults to
// deny, so a connected custodian is unreachable until these are allowed: the
// operator adds them to the baseline egress allowlist and pushes them to daemons
// on provision/integration. Returning the endpoints here (not hard-coding them in
// the operator) keeps one source of truth next to each adapter.
//
// The operator source needs no external hop, so it contributes nothing.
func EgressEndpoints(cfg SourceConfig) []string {
	f := cfg.Fields
	switch cfg.Provider {
	case ProviderOperator:
		return nil
	case ProviderAWS:
		if r := strings.TrimSpace(f["region"]); r != "" {
			// KMS regional endpoint; STS is needed when assuming a role.
			return dedup("kms."+r+".amazonaws.com", "sts."+r+".amazonaws.com")
		}
		return nil
	case ProviderGCP:
		return dedup("cloudkms.googleapis.com", "oauth2.googleapis.com")
	case ProviderAzure:
		if h := hostOf(f["vault_url"]); h != "" {
			return dedup(h, "login.microsoftonline.com")
		}
		return dedup("login.microsoftonline.com")
	case ProviderVault, ProviderOpenBao:
		if h := hostOf(f["addr"]); h != "" {
			return dedup(h)
		}
		return nil
	case ProviderCipherTrust, ProviderIBM, ProviderOCI:
		// Stubs: when wired, each will read its own endpoint field. Honor an
		// explicit endpoint/addr if the console already captured one.
		if h := hostOf(firstNonEmpty(f["endpoint"], f["addr"], f["url"])); h != "" {
			return dedup(h)
		}
		return nil
	}
	return nil
}

// hostOf extracts the hostname from a URL or host[:port] string, dropping scheme,
// port, and path. An empty or unparseable value yields "".
func hostOf(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func dedup(ss ...string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// AllEgressEndpoints is the union of the egress hosts for a set of stored sources,
// deduplicated: exactly the allowlist additions the operator pushes to daemons so
// the credential plane's own traffic is permitted.
func AllEgressEndpoints(cfgs map[string]SourceConfig) []string {
	var all []string
	for _, cfg := range cfgs {
		all = append(all, EgressEndpoints(cfg)...)
	}
	return dedup(all...)
}
