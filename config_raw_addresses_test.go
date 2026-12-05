package main

import (
	"encoding/json"
	"testing"
)

func TestRawDirectionalConfig(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			var c Config
			if err := json.Unmarshal([]byte(`{"transport":"raw","crypto":{"enabled":true,"psk":"raw-path-test","cipher":"aes-256-gcm"},"raw_profile":"ah","raw_profile_down":"esp","raw_down_local":"192.0.2.11","raw_down_peer":"198.51.100.12","peer":"198.51.100.2"}`), &c); err != nil {
				t.Fatal(err)
			}
			c.Role = role
			if role == "server" {
				c.Listen = "192.0.2.1"
			} else {
				c.BindIP = "192.0.2.1"
			}
			c.TunName, c.TunAddr = "core1", "10.40.0.1/30"
			c.applyDefaults()
			if err := c.validate(); err != nil {
				t.Fatal(err)
			}
			path := c.rawPath()
			txLocal, txPeer, rxLocal, rxPeer := c.BindIP, c.Peer, c.RawDownLocal, c.RawDownPeer
			if role == "server" {
				txLocal, txPeer, rxLocal, rxPeer = c.RawDownLocal, c.RawDownPeer, c.Listen, c.Peer
			}
			if path.SendLocal != txLocal || path.SendPeer != txPeer || path.ReceiveLocal != rxLocal || path.ReceivePeer != rxPeer {
				t.Fatalf("wrong %s endpoints: %+v", role, path)
			}
			c.RawDownPeer = ""
			if c.validate() == nil {
				t.Fatal("accepted an incomplete fixed path")
			}
			c.RawDownLocal = ""
			if c.rawPath() != nil {
				t.Fatal("empty return addresses should use ordinary RAW peer discovery")
			}
		})
	}
}
