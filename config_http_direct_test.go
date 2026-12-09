package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFlowFieldsAtConfigLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.json")
	check := func(body map[string]any, want bool) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); (err == nil) != want {
			t.Fatalf("want accepted=%t for %s, got %v", want, data, err)
		}
	}
	for _, role := range []string{"client", "server"} {
		body := map[string]any{"role": role, "transport": "ws", "tun_name": "core1", "tun_addr": "10.1.1.2/30",
			"crypto": map[string]any{"enabled": true, "psk": "flow-test"}, "http_direct_origin": "192.0.2.1:443"}
		if role == "client" {
			body["peer"], body["ws_tls"], body["ws_host"] = "192.0.2.1:443", true, "cdn.example.org"
		} else {
			body["listen"] = "192.0.2.1:443"
		}
		for _, carrier := range []string{"http", "grpc", "ws"} {
			body["cdn_carrier"] = carrier
			for _, up := range []string{"direct", "stream", "chunked"} {
				for _, down := range []string{"direct", "stream", "chunked"} {
					body["cdn_uplink"], body["cdn_downlink"] = up, down
					check(body, true)
					for key, value := range map[string]int{"http_up_workers": 8, "http_up_batch_kb": 512, "http_up_rate": 40, "http_streams": 2} {
						body[key] = value
						supported := carrier == "http" || (carrier == "grpc" && key == "http_streams")
						if up == "chunked" && key != "http_streams" {
							supported = key != "http_up_batch_kb" || role == "server" || carrier == "http"
						}
						side := role == "client" || key == "http_up_workers" || key == "http_up_batch_kb"
						active := supported && side && !(up == "direct" && down == "chunked")
						check(body, active)
						body[key] = 0
						check(body, active && key == "http_up_rate")
						delete(body, key)
					}
				}
			}
		}
		delete(body, "cdn_uplink")
		delete(body, "cdn_downlink")
		body["cdn_carrier"], body["cdn_download_mode"], body["http_up_workers"] = "http", "chunked", 8
		body["http_direct_upload"] = role == "client"
		check(body, false)
		body["cdn_download_mode"] = "stream"
		check(body, true)
		body["http_up_batch_kb"] = 7
		check(body, false)
		body["http_up_batch_kb"] = 8
		check(body, true)
	}
}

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
