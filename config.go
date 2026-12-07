package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/Angize/TUNNEL-MANAGER-CORE/internal/packet"
)

type CryptoCfg struct {
	Enabled bool   `json:"enabled"`
	PSK     string `json:"psk"`
	Cipher  string `json:"cipher"`
}

type WSSNI struct {
	Host  string `json:"host"`
	ECH   string `json:"ech"`
	Group string `json:"group"`
}

type Route struct {
	Inner   string `json:"inner"`
	Backend string `json:"backend"`
	Cert    string `json:"cert"`
	Key     string `json:"key"`
}

func (c *Config) cdnIsHTTP() bool { return c.CDNCarrier == "http" || c.CDNCarrier == "grpc" }

func (c *Config) rawPair() (string, string) {
	up := c.RawProfile
	if up == "" {
		up = "bare"
	}
	down := c.RawProfileDown
	if down == "" {
		down = up
	}
	return up, down
}

func (c *Config) rawLabel() string {
	up, down := c.rawPair()
	if up == down {
		return up
	}
	return up + "/" + down
}

func (c *Config) rawSendProfile() string {
	up, down := c.rawPair()
	if c.Role == "server" {
		return down
	}
	return up
}

func (c *Config) rawSendPtype() int {
	if c.Role == "server" {
		return c.RawGrePtypeDown
	}
	return c.RawGrePtype
}

func (c *Config) rawPortWire() int {
	if c.RawFacade {
		return packet.FacadePort(c.RawProfile)
	}
	return c.RawPort
}

func (c *Config) tunMTU() int {
	if !c.RawFacade {
		return c.MTU
	}
	return max(c.MTU-packet.FacadeOverhead(c.RawProfile), 576)
}

func (c *Config) laneCarrier() bool {
	return c.Transport == "tcp" || c.Transport == "ws"
}

func (c *Config) listenAddrs() []string {
	if len(c.ListenIPs) > 0 {
		return c.ListenIPs
	}
	return []string{c.Listen}
}

func (c *Config) tunQueues() int {
	if c.Fec {
		return 1
	}
	return c.Workers
}

const maxWorkers = packet.MaxLanes

const (
	defaultFecData   = 16
	defaultFecParity = 4
)

const maxSportEvery = 60

func (c *Config) cdnMode() string {
	if c.CDNCarrier == "grpc" {
		return "grpc"
	}
	return "post"
}

type Config struct {
	Role string `json:"role"`

	Transport string `json:"transport"`

	RawProfile string `json:"raw_profile"`

	RawDownLocal   string `json:"raw_down_local"`
	RawDownPeer    string `json:"raw_down_peer"`
	RawProfileDown string `json:"raw_profile_down"`

	RawGrePtype     int `json:"raw_gre_ptype"`
	RawGrePtypeDown int `json:"raw_gre_ptype_down"`

	RawFacade bool `json:"raw_facade"`

	RawProto int `json:"raw_proto"`

	RawPort int `json:"raw_port"`

	RawSport int `json:"raw_sport"`

	RawSportRandom bool `json:"raw_sport_random"`

	RawSportRotate int `json:"raw_sport_rotate"`

	RawDports int `json:"raw_dports"`

	SportLo int `json:"sport_lo"`

	SportHi int `json:"sport_hi"`

	Listen string `json:"listen"`

	ListenIPs []string `json:"listen_ips"`
	Peer      string   `json:"peer"`

	PeerIPs        []string `json:"peer_ips"`
	PeerRotateSecs int      `json:"peer_rotate_secs"`

	SrcIPs []string `json:"src_ips"`

	PeerSrcIPs []string `json:"peer_src_ips"`

	BindIP string `json:"bind_ip"`

	TunName string `json:"tun_name"`
	TunAddr string `json:"tun_addr"`
	MTU     int    `json:"mtu"`

	SockBuf int `json:"sock_buf"`

	TCPBuf int `json:"tcp_buf"`

	PortTries int `json:"port_tries"`

	Workers int       `json:"workers"`
	Crypto  CryptoCfg `json:"crypto"`

	Obfs bool `json:"obfs"`

	Cover    bool   `json:"cover"`
	CoverSNI string `json:"cover_sni"`

	WSHost string `json:"ws_host"`
	WSPath string `json:"ws_path"`
	WSTLS  bool   `json:"ws_tls"`

	SNISplit bool `json:"sni_split"`
	SplitPos int  `json:"split_pos"`

	SNIMode  string `json:"sni_mode"`
	SplitTTL int    `json:"split_ttl"`

	CDNCarrier       string `json:"cdn_carrier"`
	HTTPDirectOrigin string `json:"http_direct_origin"`
	HTTPDirectUpload bool   `json:"http_direct_upload"`
	CDNDownloadMode  string `json:"cdn_download_mode"`
	CDNUplink        string `json:"cdn_uplink"`
	CDNDownlink      string `json:"cdn_downlink"`

	HTTPUpWorkers int `json:"http_up_workers"`
	HTTPUpBatchKB int `json:"http_up_batch_kb"`
	HTTPUpRate    int `json:"http_up_rate"`
	HTTPStreams   int `json:"http_streams"`

	WSECH string `json:"ws_ech"`
	WSCA  string `json:"ws_ca"`

	SrvCert    string `json:"srv_cert"`
	SrvKey     string `json:"srv_key"`
	SrvECHKey  string `json:"srv_ech_key"`
	SrvECHConf string `json:"srv_ech_conf"`

	Routes []Route `json:"routes"`

	WSEdgeIPs      []string          `json:"ws_edge_ips"`
	WSEdgeIPGroups map[string]string `json:"ws_edge_ip_groups"`
	WSEdgeSNIs     []WSSNI           `json:"ws_edge_snis"`
	WSRotateSecs   int               `json:"ws_rotate_secs"`
	WSPortRoll     bool              `json:"ws_port_roll"`

	StatusPath string `json:"status_path"`

	Fec bool `json:"fec"`

	FecData   int `json:"fec_data"`
	FecParity int `json:"fec_parity"`

	FakeDesync bool   `json:"fake_desync"`
	FakeTTL    int    `json:"fake_ttl"`
	FakeCount  int    `json:"fake_count"`
	FakeMode   string `json:"fake_mode"`

	GSO bool `json:"gso"`

	Tuning *packet.TuningInput `json:"tuning"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	c.applyDefaults()
	return &c, nil
}

const minRotateSecs = 10

func sizedBuf(n int, applies bool) int {
	if n == 0 && applies {
		n = 16 << 20
	}
	if n > 0 && n < 64<<10 {
		n = 64 << 10
	}
	return min(n, 64<<20)
}

func (c *Config) applyDefaults() {
	if c.MTU <= 0 {
		c.MTU = 1400
	}
	if c.Workers < 1 {
		c.Workers = 1
	}
	if c.Workers > maxWorkers {
		c.Workers = maxWorkers
	}
	c.SockBuf = sizedBuf(c.SockBuf, sockBufCarrier(c.Transport))
	c.TCPBuf = sizedBuf(c.TCPBuf, tcpBufCarrier(c.Transport) || c.Role == "front")
	if c.Transport == "" {
		c.Transport = "udp"
	}

	if len(c.PeerIPs) > 0 {
		c.Peer = c.PeerIPs[0]
	}
	if c.Transport == "raw" {
		c.RawProfile, c.RawProfileDown = c.rawPair()
	}
	if c.Fec {
		if c.FecData == 0 {
			c.FecData = defaultFecData
		}
		if c.FecParity == 0 {
			c.FecParity = defaultFecParity
		}
	}
	if c.Transport == "ws" && c.WSPath == "" {
		c.WSPath = "/"
	}
	if c.FakeDesync {
		if c.FakeTTL <= 0 {
			c.FakeTTL = 4
		}
		if c.FakeCount <= 0 {
			c.FakeCount = 2
		}
		if c.FakeMode == "" {
			c.FakeMode = "ttl"
		}
	}
}

func (c *Config) validateEdgeGroups() error {
	grouped := len(c.WSEdgeIPGroups) > 0
	for _, s := range c.WSEdgeSNIs {
		grouped = grouped || s.Group != ""
	}
	if !grouped {
		return nil
	}
	ips, listed := map[string]int{}, map[string]bool{}
	for _, e := range c.WSEdgeIPs {
		g := c.WSEdgeIPGroups[e]
		if g == "" {
			return fmt.Errorf("ws_edge_ip_groups: edge IP %s has no group", e)
		}
		ips[g]++
		listed[e] = true
	}
	for e := range c.WSEdgeIPGroups {
		if !listed[e] {
			return fmt.Errorf("ws_edge_ip_groups names %s, which is not in ws_edge_ips", e)
		}
	}
	snis := map[string]int{}
	for _, s := range c.WSEdgeSNIs {
		if s.Group == "" {
			return fmt.Errorf("ws edge pool: SNI %s has no group while the edge IPs are grouped", s.Host)
		}
		if ips[s.Group] == 0 {
			return fmt.Errorf("ws edge pool: SNI %s is in group %q, which has no edge IP", s.Host, s.Group)
		}
		snis[s.Group]++
	}
	for g := range ips {
		if snis[g] == 0 {
			return fmt.Errorf("ws_edge_ip_groups: group %q has edge IPs but no SNI", g)
		}
	}
	return nil
}

func validatePoolEndpoint(field, e string, needPort bool) error {
	if needPort {
		host, port, err := net.SplitHostPort(e)
		if err != nil {
			return errors.New(field + " entry " + strconv.Quote(e) + " must be \"ip:port\"")
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
			return errors.New(field + " entry " + strconv.Quote(e) + " must be \"ipv4:port\"")
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return errors.New(field + " entry " + strconv.Quote(e) + " has an invalid port")
		}
		return nil
	}
	host := e
	if h, _, err := net.SplitHostPort(e); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
		return errors.New(field + " entry " + strconv.Quote(e) + " must be an IPv4 address")
	}
	return nil
}

func rawProtoBorrowed(proto int) error {
	owner, taken := packet.RawProfileOwning(proto)
	if !taken || owner == "bare" {
		return nil
	}
	return errors.New("raw_proto " + strconv.Itoa(proto) + " is the \"" + owner +
		"\" profile's protocol number, and a headerless carrier sends that number with no header at all —" +
		" a middlebox parses the ciphertext as a " + owner + " header and drops the flow." +
		" Use raw_profile \"" + owner + "\" instead")
}

func (c *Config) rawPath() *packet.RawPath {
	if c.RawDownLocal == "" && c.RawDownPeer == "" {
		return nil
	}
	if c.Role == "client" {
		return &packet.RawPath{SendLocal: c.BindIP, SendPeer: c.Peer, ReceiveLocal: c.RawDownLocal, ReceivePeer: c.RawDownPeer}
	}
	return &packet.RawPath{SendLocal: c.RawDownLocal, SendPeer: c.RawDownPeer, ReceiveLocal: c.Listen, ReceivePeer: c.Peer}
}

func (c *Config) validate() error {
	if path := c.rawPath(); path != nil {
		if c.Transport != "raw" || (c.Role != "client" && c.Role != "server") || len(c.PeerIPs)+len(c.SrcIPs)+len(c.PeerSrcIPs)+len(c.ListenIPs) != 0 {
			return errors.New("directional addresses require a direct RAW tunnel with fixed IPv4 endpoints")
		}
		for _, addr := range []string{path.SendLocal, path.SendPeer, path.ReceiveLocal, path.ReceivePeer} {
			ip := net.ParseIP(addr)
			if ip.To4() == nil || ip.IsUnspecified() || ip.IsMulticast() {
				return fmt.Errorf("invalid directional RAW endpoint %q", addr)
			}
		}
	}
	switch c.Role {
	case "server":
		if c.Listen == "" {
			return errors.New("server role requires \"listen\"")
		}

		if len(c.ListenIPs) > 0 && c.Transport != "" && c.Transport != "udp" && c.Transport != "tcp" {
			return errors.New("listen_ips is read only by the udp and tcp servers; transport \"" + c.Transport + "\" binds \"listen\" alone")
		}
		for _, la := range c.ListenIPs {
			if err := validatePoolEndpoint("listen_ips", la, true); err != nil {
				return err
			}
		}
	case "client":
		if c.Peer == "" && len(c.PeerIPs) == 0 {
			return errors.New("client role requires \"peer\" (or a peer_ips rotation pool)")
		}
	case "front":
		if c.Listen == "" {
			return errors.New("front role requires \"listen\"")
		}
		if len(c.Routes) == 0 {
			return errors.New("front role requires at least one route")
		}
		if c.SrvECHKey == "" || c.SrvECHConf == "" {
			return errors.New("front role requires srv_ech_key and srv_ech_conf: without ECH every inner name travels in the clear")
		}
		seen := map[string]bool{}
		for i, r := range c.Routes {
			if r.Inner == "" {
				return fmt.Errorf("route %d requires \"inner\" (the hidden name the client sends)", i)
			}
			if seen[r.Inner] {
				return fmt.Errorf("route %d: duplicate inner name %q", i, r.Inner)
			}
			seen[r.Inner] = true
			if err := validatePoolEndpoint("backend", r.Backend, true); err != nil {
				return fmt.Errorf("route %q: %w", r.Inner, err)
			}
			if r.Cert == "" || r.Key == "" {
				return fmt.Errorf("route %q needs both cert and key", r.Inner)
			}
		}
		return nil
	default:
		return errors.New("role must be \"server\", \"client\" or \"front\"")
	}
	if c.BindIP != "" && net.ParseIP(c.BindIP) == nil {
		return errors.New("bind_ip must be a valid IP address")
	}
	switch c.Transport {
	case "", "udp", "tcp":
	case "raw":
		if c.RawProfile != "" && !packet.RawProfileValid(c.RawProfile) {
			return errors.New("raw_profile must be one of " + strings.Join(packet.RawProfileNames(), "|"))
		}
		if c.RawProfileDown != "" && !packet.RawProfileValid(c.RawProfileDown) {
			return errors.New("raw_profile_down must be one of " + strings.Join(packet.RawProfileNames(), "|"))
		}
		up, down := c.rawPair()
		ported := strings.Join(packet.RawPortedProfiles(), "|")
		upPorts := packet.RawProfileHasPorts(up)
		forgesPorts := upPorts || packet.RawProfileHasPorts(down)
		noPorts := " (raw_profile \"" + up + "\" and raw_profile_down \"" + down + "\" forge no ports)"
		noUpPorts := ", so raw_profile (what the client sends) must be one of " + ported +
			" (raw_profile \"" + up + "\" forges no ports)"

		if c.RawGrePtype < 0 || c.RawGrePtype > 0xffff {
			return errors.New("raw_gre_ptype must be in 0..65535 (0 = the default 0x0800, the GRE protocol-type field)")
		}
		if c.RawGrePtypeDown < 0 || c.RawGrePtypeDown > 0xffff {
			return errors.New("raw_gre_ptype_down must be in 0..65535 (0 = the default 0x0800, the GRE protocol-type field)")
		}
		if c.RawGrePtype != 0 && up != "gre" {
			return errors.New("raw_gre_ptype sets the GRE protocol-type field the client sends, so raw_profile must be \"gre\" (raw_profile \"" + up + "\" builds no GRE header)")
		}
		if c.RawGrePtypeDown != 0 && down != "gre" {
			return errors.New("raw_gre_ptype_down sets the GRE protocol-type field the server sends, so raw_profile_down must be \"gre\" (raw_profile_down \"" + down + "\" builds no GRE header)")
		}

		if c.RawProto != 0 {
			if up != "bare" && down != "bare" {
				return errors.New("raw_proto overrides the outer protocol number for the \"bare\" profile only (raw_profile \"" + up + "\" and raw_profile_down \"" + down + "\" are tied to their forged headers)")
			}
			if c.RawProto < 1 || c.RawProto > 255 {
				return errors.New("raw_proto must be in 1..255 (0 = the profile's native protocol number)")
			}
			if err := rawProtoBorrowed(c.RawProto); err != nil {
				return err
			}
		}

		if c.RawPort != 0 {
			if !forgesPorts {
				return errors.New("raw_port sets the forged server port of the " + ported + " profiles only" + noPorts)
			}
			if c.RawPort < 1 || c.RawPort > 65535 {
				return errors.New("raw_port must be in 1..65535 (0 = the profile default 443)")
			}
		}

		if c.RawSportRandom && !upPorts {
			return errors.New("raw_sport_random re-draws the client's forged source port" + noUpPorts)
		}
		if c.RawSport != 0 {
			if !forgesPorts {
				return errors.New("raw_sport sets the forged client port of the " + ported + " profiles only" + noPorts)
			}
			if c.RawSport < 1 || c.RawSport > 65535 {
				return errors.New("raw_sport must be in 1..65535 (0 = the profile default 51820)")
			}

			if c.RawSportRandom {
				return errors.New("raw_sport fixes the forged client source port and raw_sport_random rolls it" +
					" -- set one or the other, not both")
			}
		}
		if c.RawSportRotate != 0 {
			if !forgesPorts {
				return errors.New("raw_sport_rotate cycles the forged source port, so it needs a profile that forges one" +
					" (raw_profile \"" + up + "\" and raw_profile_down \"" + down + "\" build no L4 header; use one of " + ported + ")")
			}
			if c.RawSportRotate < 1 || c.RawSportRotate > maxSportEvery {
				return fmt.Errorf("raw_sport_rotate must be in 1..%d (0 = off; a new forged source port every N packets, N under the middlebox per-tuple budget)", maxSportEvery)
			}
			if c.RawSport != 0 || c.RawSportRandom {
				return errors.New("raw_sport_rotate continuously re-picks the forged source port, so it cannot combine with raw_sport (fixed) or raw_sport_random (rolls once)")
			}
		}
		if c.RawDports != 0 {
			if c.RawSportRotate == 0 {
				return errors.New("raw_dports spreads the forged DESTINATION port so each source port is worth that many flow-table buckets, which only means something while raw_sport_rotate is cycling the source; set raw_sport_rotate too")
			}
			if !upPorts {
				return errors.New("raw_dports spreads the client's forged destination port" + noUpPorts)
			}
			if c.RawDports < 1 || c.RawDports > packet.MaxDports {
				return fmt.Errorf("raw_dports must be in 1..%d (1 = the single configured raw_port; N = that port plus N-1 more drawn from the service-port pool)", packet.MaxDports)
			}
		}
		if c.RawFacade {
			if up != down || !packet.FacadeSupported(up) {
				return errors.New("raw_facade dresses udp as DNS and tcp as HTTP in both directions, so raw_profile and raw_profile_down must both be \"udp\" or both \"tcp\" (raw_profile \"" + up + "\", raw_profile_down \"" + down + "\")")
			}
			if c.RawPort != 0 || c.RawDports != 0 {
				return errors.New("raw_facade sets the forged service port itself (53 for DNS, 80 for HTTP), so it cannot combine with raw_port or raw_dports")
			}
		}
		if !c.Crypto.Enabled {
			return errors.New("raw transport requires crypto enabled (the AEAD both encrypts and authenticates each raw packet)")
		}
	case "ws":
		if c.CDNUplink != "" || c.CDNDownlink != "" {
			if !packet.ValidCDNPath(c.CDNUplink) || !packet.ValidCDNPath(c.CDNDownlink) || c.HTTPDirectOrigin == "" || c.HTTPDirectUpload || c.CDNDownloadMode != "" {
				return errors.New("cdn_uplink and cdn_downlink require a shared origin and two paths: direct, stream or chunked")
			}
		}
		if c.CDNDownloadMode != "" {
			if c.CDNDownloadMode != "stream" && c.CDNDownloadMode != "chunked" {
				return errors.New("cdn_download_mode must be stream or chunked")
			}
			if c.HTTPDirectOrigin == "" || (c.Role == "client" && !c.HTTPDirectUpload) {
				return errors.New("cdn_download_mode requires a direct client uplink")
			}
		}
		if c.HTTPDirectUpload && (c.Role != "client" || c.HTTPDirectOrigin == "") {
			return errors.New("http_direct_upload needs a client with http_direct_origin")
		}
		if c.HTTPDirectOrigin != "" {
			if !c.Crypto.Enabled || c.SrvCert != "" || (c.Role == "client" && !c.WSTLS) {
				return errors.New("direct transport requires tunnel encryption, CDN TLS and the shared origin listener")
			}
			if err := validatePoolEndpoint("http_direct_origin", c.HTTPDirectOrigin, true); err != nil {
				return err
			}
		}
		if c.WSTLS && c.Role == "client" && c.WSHost == "" && len(c.WSEdgeIPs) == 0 && !(c.CDNUplink == "direct" && c.CDNDownlink == "direct") {
			return errors.New("ws_tls requires ws_host (the TLS SNI / fronting domain)")
		}

		if c.WSECH != "" {
			if !c.WSTLS || c.Role != "client" {
				return errors.New("ws_ech requires ws_tls on a client")
			}
			if _, err := base64.StdEncoding.DecodeString(c.WSECH); err != nil {
				return errors.New("ws_ech is not valid base64")
			}
		}

		if c.WSCA != "" && c.Role != "client" {
			return errors.New("ws_ca is a client-side trusted CA for the server certificate")
		}

		if c.SrvCert != "" || c.SrvKey != "" || c.SrvECHKey != "" || c.SrvECHConf != "" {
			if c.Role != "server" {
				return errors.New("srv_cert/srv_key/srv_ech_* configure server-side TLS/ECH termination and belong to the server role")
			}
			if c.SrvCert == "" || c.SrvKey == "" {
				return errors.New("server TLS termination needs both srv_cert and srv_key")
			}
			if (c.SrvECHKey == "") != (c.SrvECHConf == "") {
				return errors.New("srv_ech_key and srv_ech_conf must be set together")
			}
			if c.CDNCarrier == "grpc" {
				return errors.New("server TLS termination covers the ws and http carriers only: it offers http/1.1, " +
					"and a grpc client speaks HTTP/2 alone")
			}
		}

		if c.HTTPStreams != 0 {
			if c.Role != "client" || (c.CDNCarrier != "http" && c.CDNCarrier != "grpc") {
				return errors.New("http_streams applies to an http- or grpc-carrier CLIENT only")
			}
			if c.HTTPStreams < 0 || c.HTTPStreams > packet.MaxHTTPStreams {
				return fmt.Errorf("http_streams must be between 1 and %d (0 = default)", packet.MaxHTTPStreams)
			}
		}
		if c.HTTPUpRate != 0 && (c.Role != "client" || c.CDNCarrier != "http") {
			return errors.New("http_up_rate paces the client's POSTs and applies to an http-carrier CLIENT only")
		}
		if c.HTTPUpWorkers != 0 || c.HTTPUpBatchKB != 0 || c.HTTPUpRate != 0 {
			if c.CDNCarrier != "http" {
				return errors.New("http_up_workers/http_up_batch_kb/http_up_rate apply to the http carrier only")
			}
			if c.HTTPUpWorkers < 0 || c.HTTPUpWorkers > packet.MaxHTTPUpWorkers {
				return fmt.Errorf("http_up_workers must be between 1 and %d (0 = default)", packet.MaxHTTPUpWorkers)
			}

			if c.HTTPUpBatchKB < 0 || c.HTTPUpBatchKB > packet.MaxHTTPUpBatchKB {
				return fmt.Errorf("http_up_batch_kb must be between 0 and %d (0 = default; a value below 8 is raised to 8)", packet.MaxHTTPUpBatchKB)
			}
			if c.HTTPUpRate < 0 || c.HTTPUpRate > packet.MaxHTTPUpRate {
				return fmt.Errorf("http_up_rate must be between 1 and %d POSTs/sec (0 = unpaced)", packet.MaxHTTPUpRate)
			}
		}
		if c.SNISplit {
			if !c.WSTLS || c.Role != "client" {
				return errors.New("sni_split requires ws_tls on a client")
			}
			if c.SplitPos < 0 || c.SplitPos > 1400 {
				return errors.New("split_pos must be between 0 and 1400")
			}
			switch c.SNIMode {
			case "", "split", "disorder", "fake":
			default:
				return errors.New("sni_mode must be \"split\", \"disorder\", or \"fake\"")
			}

			if c.SplitTTL < 0 || c.SplitTTL > packet.MaxHopBudget {
				return fmt.Errorf("split_ttl must be between 0 and %d (0 = default); above that the "+
					"disorder head reaches the server and the mode is a no-op", packet.MaxHopBudget)
			}
		}

		switch c.CDNCarrier {
		case "", "ws", "http", "grpc":
		default:
			return errors.New("cdn_carrier must be \"ws\", \"http\" or \"grpc\"")
		}
		if c.CDNCarrier == "grpc" && c.Role == "client" && !c.WSTLS && len(c.WSEdgeIPs) == 0 {
			return errors.New("cdn_carrier \"" + c.CDNCarrier + "\" requires ws_tls (needs HTTP/2 to the edge)")
		}

		if c.WSRotateSecs < 0 {
			return errors.New("ws_rotate_secs must be >= 0 (0 = rotate only on a failed edge)")
		}

		if c.WSPortRoll && c.Role != "client" {
			return errors.New("ws_port_roll re-dials the client's connection on a fresh source port " +
				"(a server listens, it does not dial)")
		}

		if len(c.WSEdgeIPs) > 0 || len(c.WSEdgeSNIs) > 0 {
			if c.Role != "client" || !c.WSTLS {
				return errors.New("ws edge pool requires ws_tls on a client")
			}
			if len(c.WSEdgeIPs) == 0 || len(c.WSEdgeSNIs) == 0 {
				return errors.New("ws edge pool needs at least one edge IP and one SNI")
			}

			for _, e := range c.WSEdgeIPs {
				if err := validatePoolEndpoint("ws_edge_ips", e, true); err != nil {
					return err
				}
			}
			for _, s := range c.WSEdgeSNIs {
				if s.Host == "" {
					return errors.New("ws edge pool: an SNI entry has no host")
				}
				if s.ECH != "" {
					if _, err := base64.StdEncoding.DecodeString(s.ECH); err != nil {
						return errors.New("ws edge pool: an SNI has invalid base64 ech")
					}
				}
			}
			if err := c.validateEdgeGroups(); err != nil {
				return err
			}
		}
	default:
		return errors.New("transport must be \"udp\", \"tcp\", \"raw\", or \"ws\"")
	}

	for _, k := range []struct {
		name, transport string
		set             bool
	}{
		{"raw_profile", "raw", c.RawProfile != ""},
		{"raw_profile_down", "raw", c.RawProfileDown != ""},
		{"raw_gre_ptype", "raw", c.RawGrePtype != 0},
		{"raw_gre_ptype_down", "raw", c.RawGrePtypeDown != 0},
		{"raw_proto", "raw", c.RawProto != 0},
		{"raw_port", "raw", c.RawPort != 0},
		{"raw_sport", "raw", c.RawSport != 0},
		{"raw_sport_random", "raw", c.RawSportRandom},
		{"raw_sport_rotate", "raw", c.RawSportRotate != 0},
		{"raw_dports", "raw", c.RawDports != 0},
		{"raw_facade", "raw", c.RawFacade},
		{"cdn_carrier", "ws", c.CDNCarrier != ""},
		{"http_direct_origin", "ws", c.HTTPDirectOrigin != ""},
		{"http_direct_upload", "ws", c.HTTPDirectUpload},
		{"cdn_download_mode", "ws", c.CDNDownloadMode != ""},
		{"cdn_uplink", "ws", c.CDNUplink != ""},
		{"cdn_downlink", "ws", c.CDNDownlink != ""},
		{"http_streams", "ws", c.HTTPStreams != 0},
		{"http_up_workers", "ws", c.HTTPUpWorkers != 0},
		{"http_up_batch_kb", "ws", c.HTTPUpBatchKB != 0},
		{"http_up_rate", "ws", c.HTTPUpRate != 0},
		{"ws_edge_ips", "ws", len(c.WSEdgeIPs) > 0},
		{"ws_edge_ip_groups", "ws", len(c.WSEdgeIPGroups) > 0},
		{"ws_edge_snis", "ws", len(c.WSEdgeSNIs) > 0},
		{"ws_rotate_secs", "ws", c.WSRotateSecs != 0},
		{"ws_port_roll", "ws", c.WSPortRoll},
		{"ws_host", "ws", c.WSHost != ""},
		{"ws_path", "ws", c.WSPath != ""},
		{"ws_tls", "ws", c.WSTLS},
		{"ws_ech", "ws", c.WSECH != ""},
		{"ws_ca", "ws", c.WSCA != ""},
		{"srv_cert", "ws", c.SrvCert != ""},
		{"srv_key", "ws", c.SrvKey != ""},
		{"srv_ech_key", "ws", c.SrvECHKey != ""},
		{"srv_ech_conf", "ws", c.SrvECHConf != ""},
		{"sni_split", "ws", c.SNISplit},
		{"split_pos", "ws", c.SplitPos != 0},
		{"sni_mode", "ws", c.SNIMode != ""},
		{"split_ttl", "ws", c.SplitTTL != 0},
	} {
		if k.set && c.Transport != k.transport {
			return errors.New(k.name + " belongs to the " + k.transport + " transport; transport \"" + c.Transport +
				"\" would carry it no further than this file")
		}
	}

	if len(c.PeerIPs) > 0 {
		if c.Role != "client" {
			return errors.New("peer_ips is a client rotation pool (a server listens, it does not dial)")
		}
		switch c.Transport {
		case "", "udp", "tcp", "raw":
		default:
			return errors.New("peer_ips is only for the direct transports (udp, tcp, raw) — ws has its own edge pool")
		}

		needPort := c.Transport != "raw"
		for _, e := range c.PeerIPs {
			if err := validatePoolEndpoint("peer_ips", e, needPort); err != nil {
				return err
			}
		}
	}

	if len(c.SrcIPs) > 0 {
		if c.Role != "client" {
			return errors.New("src_ips is a client source rotation pool (a server does not dial)")
		}
		switch c.Transport {
		case "", "udp", "tcp", "raw":
		default:
			return errors.New("src_ips is only for the direct transports (udp, tcp, raw) — ws has its own edge pool")
		}
		for _, e := range c.SrcIPs {
			if err := validatePoolEndpoint("src_ips", e, false); err != nil {
				return err
			}
		}
	}
	if len(c.PeerSrcIPs) > 0 {
		if c.Role != "server" {
			return errors.New("peer_src_ips is a server-side view of the client's source pool")
		}
		switch c.Transport {
		case "raw":
		default:
			return errors.New("peer_src_ips is only for the raw transport (udp/tcp re-learn the source on their own)")
		}
		for _, e := range c.PeerSrcIPs {
			if err := validatePoolEndpoint("peer_src_ips", e, false); err != nil {
				return err
			}
		}
	}

	for _, r := range []struct {
		name string
		secs int
	}{{"peer_rotate_secs", c.PeerRotateSecs}, {"ws_rotate_secs", c.WSRotateSecs}} {
		if r.secs > 0 && r.secs < minRotateSecs {
			return fmt.Errorf("%s (%ds) must be at least %ds: the endpoint it selects never gets to "+
				"answer before the next rotation moves on, so nothing is ever judged", r.name, r.secs, minRotateSecs)
		}
	}
	if c.PeerRotateSecs < 0 {
		return errors.New("peer_rotate_secs must be >= 0 (0 = rotate only on a dead peer)")
	}
	if c.SportLo != 0 || c.SportHi != 0 {
		if c.SportLo < packet.MinSportBandLo || c.SportHi > 65535 || c.SportHi < c.SportLo {
			return fmt.Errorf("sport_lo/sport_hi must be a range inside %d..65535 with lo <= hi"+
				" (below %d is a privileged port, which no carrier has a reason to claim as a source)",
				packet.MinSportBandLo, packet.MinSportBandLo)
		}
		if c.SportHi-c.SportLo+1 < packet.MinSportBandSpan {
			return fmt.Errorf("sport_lo..sport_hi spans %d ports; it must span at least %d"+
				" (a band narrower than that is a fixed port with extra steps)",
				c.SportHi-c.SportLo+1, packet.MinSportBandSpan)
		}
	}
	if c.PortTries < 0 || c.PortTries > packet.MaxPortTries {
		return fmt.Errorf("port_tries must be between 1 and %d (0 = default): how many source ports one rung may spend",
			packet.MaxPortTries)
	}
	if t := c.Tuning; t != nil {
		for _, s := range []struct {
			name   string
			steps  []int64
			lo, hi int64
		}{
			{"suspect_backoff", t.SuspectBackoff, packet.BackoffStepMin, packet.BackoffStepMax},
			{"ladder_revive", t.LadderRevive, packet.ReviveStepMin, packet.ReviveStepMax},
		} {
			for i, v := range s.steps {
				if v < s.lo || v > s.hi {
					return fmt.Errorf("tuning.%s[%d] is %d; every step must be in %d..%d seconds (an empty list = default)",
						s.name, i, v, s.lo, s.hi)
				}
			}
		}
		if t.DeadRetestSecs != 0 && (t.DeadRetestSecs < packet.DeadRetestMin || t.DeadRetestSecs > packet.DeadRetestMax) {
			return fmt.Errorf("tuning.dead_retest_secs must be in %d..%d seconds (0 = default)",
				packet.DeadRetestMin, packet.DeadRetestMax)
		}
	}
	if c.TunAddr == "" {
		return errors.New("tun_addr is required")
	}
	if c.Crypto.Enabled && c.Crypto.PSK == "" {
		return errors.New("crypto enabled but psk is empty")
	}
	if c.Obfs && !c.Crypto.Enabled {
		return errors.New("obfs requires crypto enabled")
	}

	if c.Fec {
		switch c.Transport {
		case "", "udp", "raw":
		default:
			return fmt.Errorf("fec is not supported on the %s carrier — only on the datagram carriers (udp, raw)", c.Transport)
		}
		if c.FecData < 0 || c.FecParity < 0 {
			return fmt.Errorf("fec_data / fec_parity must be >= 0 (0 defaults to %d / %d)", defaultFecData, defaultFecParity)
		}

		ed, ep := c.FecData, c.FecParity
		if ed == 0 {
			ed = defaultFecData
		}
		if ep == 0 {
			ep = defaultFecParity
		}
		if ed+ep > 255 {
			return fmt.Errorf("effective fec_data (default %d) + fec_parity (default %d) must satisfy fec_data>=1, fec_parity>=1, fec_data+fec_parity<=255", defaultFecData, defaultFecParity)
		}

		if ed > packet.MaxFecData {
			return fmt.Errorf("fec_data must be at most %d: the sender holds a whole block before any of it leaves, so a bigger block only adds latency and memory -- what a block can repair is decided by fec_parity, not by its size", packet.MaxFecData)
		}
	}
	if c.FakeDesync {
		switch c.Transport {
		case "raw", "tcp", "ws":
		default:
			return errors.New("fake_desync is supported on the raw, tcp and ws carriers (not plain udp)")
		}

		if c.cdnIsHTTP() {
			return errors.New("fake_desync does not work on the HTTP carrier (its conn has no real TCP 4-tuple to mirror) — use the plain ws mode, or turn desync off")
		}
		if c.FakeTTL < 0 || c.FakeTTL > packet.MaxHopBudget {
			return fmt.Errorf("fake_ttl must be between 0 and %d (0 defaults to 4); above that the "+
				"decoy reaches the server", packet.MaxHopBudget)
		}
		if c.FakeCount < 0 || c.FakeCount > 64 {
			return errors.New("fake_count must be between 0 and 64 (0 defaults to 2)")
		}
		switch c.FakeMode {
		case "", "ttl", "badsum", "both":
		default:
			return errors.New("fake_mode must be \"ttl\", \"badsum\", or \"both\"")
		}

		if c.FakeMode == "both" && c.FakeCount == 1 {
			return errors.New("fake_mode \"both\" needs fake_count >= 2 (one decoy cannot be both a low-TTL and a bad-checksum packet)")
		}
		if c.Transport == "raw" && c.Role == "client" && (c.FakeMode == "badsum" || c.FakeMode == "both") &&
			!packet.RawProfileHasSum(c.rawSendProfile()) {
			return fmt.Errorf("fake_mode %q needs a raw profile with a transport checksum (udp, tcp, sctp, icmp): "+
				"the %s header has none, so a bad-checksum decoy would be a valid packet that reaches the server — use fake_mode \"ttl\"",
				c.FakeMode, c.rawSendProfile())
		}
	}
	if c.Cover && c.Transport != "tcp" {
		return errors.New("cover (TLS) requires transport \"tcp\"")
	}

	if c.Cover && !c.Crypto.Enabled {
		return errors.New("cover (TLS) requires crypto enabled (the REALITY auth token is keyed on the PSK)")
	}
	if c.Cover && c.CoverSNI == "" {
		return errors.New("cover (TLS) requires cover_sni (the SNI to present)")
	}
	return nil
}
