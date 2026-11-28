package cred

import (
	"reflect"
	"testing"
)

func TestEgressEndpointsPerProvider(t *testing.T) {
	cases := []struct {
		name string
		cfg  SourceConfig
		want []string
	}{
		{"operator has no hop", SourceConfig{Provider: ProviderOperator}, nil},
		{"aws regional kms+sts", SourceConfig{Provider: ProviderAWS, Fields: map[string]string{"region": "eu-north-1"}},
			[]string{"kms.eu-north-1.amazonaws.com", "sts.eu-north-1.amazonaws.com"}},
		{"gcp fixed", SourceConfig{Provider: ProviderGCP, Fields: map[string]string{"project": "p"}},
			[]string{"cloudkms.googleapis.com", "oauth2.googleapis.com"}},
		{"azure vault host + aad", SourceConfig{Provider: ProviderAzure, Fields: map[string]string{"vault_url": "https://kv1.vault.azure.net"}},
			[]string{"kv1.vault.azure.net", "login.microsoftonline.com"}},
		{"openbao host from url", SourceConfig{Provider: ProviderOpenBao, Fields: map[string]string{"addr": "https://bao.example.com:8200/x"}},
			[]string{"bao.example.com"}},
		{"hashicorp vault host", SourceConfig{Provider: ProviderVault, Fields: map[string]string{"addr": "vault.corp:8200"}},
			[]string{"vault.corp"}},
	}
	for _, c := range cases {
		got := EgressEndpoints(c.cfg)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestAllEgressEndpointsDedup(t *testing.T) {
	cfgs := map[string]SourceConfig{
		"a": {Provider: ProviderAWS, Fields: map[string]string{"region": "eu-north-1"}},
		"b": {Provider: ProviderGCP, Fields: map[string]string{"project": "p"}},
		"c": {Provider: ProviderOperator},
	}
	got := AllEgressEndpoints(cfgs)
	if len(got) != 4 {
		t.Fatalf("want 4 unique endpoints (2 aws + 2 gcp), got %v", got)
	}
}
