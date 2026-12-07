package main

import (
	"encoding/json"
	"testing"
)

func TestHTTPDirectOriginConfig(t *testing.T) {
	var base Config
	if err := json.Unmarshal([]byte(`{"role":"client","transport":"ws","cdn_carrier":"http","crypto":{"enabled":true,"psk":"http-test"},"ws_tls":true,"ws_host":"cdn.example.org","peer":"198.51.100.20:443","tun_name":"core1","tun_addr":"10.1.1.2/30","http_direct_origin":"192.0.2.1:25303"}`), &base); err != nil {
		t.Fatal(err)
	}
	base.applyDefaults()
	for _, carrier := range []string{"", "ws", "http", "grpc"} {
		for _, upload := range []bool{false, true} {
			cfg := base
			cfg.CDNCarrier, cfg.HTTPDirectUpload = carrier, upload
			if err := cfg.validate(); err != nil {
				t.Fatalf("carrier=%q direct upload=%v: %v", carrier, upload, err)
			}
		}
	}
	base.HTTPDirectUpload = true
	base.CDNDownloadMode = "stream"
	for reason, mutate := range map[string]func(*Config){
		"invalid download mode":    func(c *Config) { c.CDNDownloadMode = "other" },
		"wrong download direction": func(c *Config) { c.HTTPDirectUpload = false },
		"missing direct origin":    func(c *Config) { c.HTTPDirectOrigin = "" },
		"server upload flag":       func(c *Config) { c.Role = "server" },
		"wrong carrier":            func(c *Config) { c.CDNCarrier = "invalid" },
		"unencrypted tunnel":       func(c *Config) { c.Crypto.Enabled = false },
		"unencrypted edge":         func(c *Config) { c.WSTLS = false },
		"unresolved origin":        func(c *Config) { c.HTTPDirectOrigin = "cdn.example.org:443" },
	} {
		cfg := base
		mutate(&cfg)
		if cfg.validate() == nil {
			t.Errorf("accepted %s", reason)
		}
	}
}
