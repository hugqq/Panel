package wireguard

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

type NetworkConfig struct {
	ID           string `json:"id"`
	Interface    string `json:"interface"`
	CIDR         string `json:"cidr"`
	ListenPort   int    `json:"listen_port"`
	HubNodeID    string `json:"hub_node_id"`
	MTU          int    `json:"mtu"`
	AutoFirewall bool   `json:"auto_firewall"`
	Enabled      bool   `json:"enabled"`
}

type Peer struct {
	ID            string `json:"id"`
	PeerType      string `json:"peer_type"`
	NodeID        string `json:"node_id"`
	Name          string `json:"name"`
	OverlayIP     string `json:"overlay_ip"`
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint"`
	IsNAT         bool   `json:"is_nat"`
	KeepaliveSec  int    `json:"keepalive_sec"`
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	LastHandshake int64  `json:"last_handshake_at"`
	Enabled       bool   `json:"enabled"`
}

type Manager struct {
	st   *store.Store
	prov provider.OSProvider
}

func NewManager(st *store.Store) *Manager {
	return &Manager{st: st}
}

func (m *Manager) SetProvider(prov provider.OSProvider) {
	m.prov = prov
}

// GenerateKeyPair creates a standard WireGuard Curve25519 Base64 keypair.
func GenerateKeyPair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

func parseIPv4CIDR(cidr string) (net.IP, *net.IPNet, int, error) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ipNet == nil {
		return nil, nil, 0, fmt.Errorf("invalid wireguard CIDR %q", cidr)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return nil, nil, 0, fmt.Errorf("wireguard IPv4 allocation requires an IPv4 CIDR (got %q)", cidr)
	}
	ones, _ := ipNet.Mask.Size()
	return ip4, ipNet, ones, nil
}

func ipToUint32(ip net.IP) uint32 {
	b := ip.To4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func uint32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func allocateNextIPv4(cidr string, used map[string]bool, preferStart uint32) (string, int, error) {
	baseIP, _, ones, err := parseIPv4CIDR(cidr)
	if err != nil {
		return "", 0, err
	}
	hostBits := 32 - ones
	if hostBits < 2 {
		return "", ones, errors.New("wireguard CIDR subnet too small")
	}
	totalHosts := uint32(1) << hostBits
	baseVal := ipToUint32(baseIP)
	first := baseVal + 2
	last := baseVal + totalHosts - 2
	if last < first {
		return "", ones, errors.New("wireguard CIDR has no assignable host addresses")
	}
	if preferStart >= first && preferStart <= last {
		for v := preferStart; v <= last; v++ {
			cand := uint32ToIP(v).String()
			if !used[cand] {
				return cand, ones, nil
			}
		}
	}
	for v := first; v <= last; v++ {
		cand := uint32ToIP(v).String()
		if !used[cand] {
			return cand, ones, nil
		}
	}
	return "", ones, errors.New("wireguard CIDR address pool exhausted")
}

func (m *Manager) Topology() (NetworkConfig, []Peer, error) {
	var cfg NetworkConfig
	var af, en int
	err := m.st.DB.QueryRow(`SELECT id, interface_name, cidr, listen_port, hub_node_id, mtu, auto_firewall, enabled FROM wg_networks LIMIT 1`).
		Scan(&cfg.ID, &cfg.Interface, &cfg.CIDR, &cfg.ListenPort, &cfg.HubNodeID, &cfg.MTU, &af, &en)
	if err != nil {
		return cfg, nil, err
	}
	cfg.AutoFirewall = af == 1
	cfg.Enabled = en == 1

	rows, err := m.st.DB.Query(`SELECT id, peer_type, COALESCE(node_id,''), name, overlay_ip, public_key, endpoint, is_nat, keepalive_sec, rx_bytes, tx_bytes, last_handshake_at, enabled FROM wg_peers ORDER BY peer_type DESC, overlay_ip ASC`)
	if err != nil {
		return cfg, nil, err
	}
	defer rows.Close()
	var peers []Peer
	for rows.Next() {
		var p Peer
		var nat, pen int
		if rows.Scan(&p.ID, &p.PeerType, &p.NodeID, &p.Name, &p.OverlayIP, &p.PublicKey, &p.Endpoint, &nat, &p.KeepaliveSec, &p.RxBytes, &p.TxBytes, &p.LastHandshake, &pen) == nil {
			p.IsNAT = nat == 1
			p.Enabled = pen == 1
			peers = append(peers, p)
		}
	}
	return cfg, peers, nil
}

func (m *Manager) EnsureLocalHubPeer() (Peer, error) {
	cfg, peers, err := m.Topology()
	if err != nil {
		return Peer{}, err
	}
	for _, p := range peers {
		if p.NodeID == "local" {
			return p, nil
		}
	}
	baseIP, _, _, err := parseIPv4CIDR(cfg.CIDR)
	if err != nil {
		return Peer{}, err
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return Peer{}, err
	}
	privEnc, err := m.st.Vault.Encrypt(priv)
	if err != nil {
		return Peer{}, err
	}
	overlay := uint32ToIP(ipToUint32(baseIP) + 1).String()
	now := time.Now().Unix()
	id := "wgp_" + vault.RandomHex(6)
	_, err = m.st.DB.Exec(`INSERT INTO wg_peers(id, network_id, peer_type, node_id, name, overlay_ip, public_key, private_key_enc, endpoint, is_nat, keepalive_sec, enabled, created_at, updated_at)
		VALUES (?, ?, 'node', 'local', 'master-hub', ?, ?, ?, ?, 0, 25, 1, ?, ?)`,
		id, cfg.ID, overlay, pub, privEnc, fmt.Sprintf(":%d", cfg.ListenPort), now, now)
	if err != nil {
		return Peer{}, err
	}
	return Peer{ID: id, PeerType: "node", NodeID: "local", Name: "master-hub", OverlayIP: overlay, PublicKey: pub, Enabled: true}, nil
}

func (m *Manager) EnsureNodePeer(nodeID, name, publicIP string) (Peer, error) {
	cfg, peers, err := m.Topology()
	if err != nil {
		return Peer{}, err
	}
	used := make(map[string]bool)
	for _, p := range peers {
		if p.NodeID == nodeID {
			return p, nil
		}
		used[p.OverlayIP] = true
	}
	baseIP, _, _, err := parseIPv4CIDR(cfg.CIDR)
	if err != nil {
		return Peer{}, err
	}
	used[uint32ToIP(ipToUint32(baseIP)+1).String()] = true
	nextIP, _, err := allocateNextIPv4(cfg.CIDR, used, ipToUint32(baseIP)+2)
	if err != nil {
		return Peer{}, err
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return Peer{}, err
	}
	privEnc, err := m.st.Vault.Encrypt(priv)
	if err != nil {
		return Peer{}, err
	}
	ep := ""
	isNAT := 1
	if ip := net.ParseIP(strings.TrimSpace(publicIP)); ip != nil && !ip.IsLoopback() {
		ep = net.JoinHostPort(ip.String(), strconv.Itoa(cfg.ListenPort))
		isNAT = 0
	}
	now := time.Now().Unix()
	id := "wgp_" + vault.RandomHex(6)
	_, err = m.st.DB.Exec(`INSERT INTO wg_peers(id, network_id, peer_type, node_id, name, overlay_ip, public_key, private_key_enc, endpoint, is_nat, keepalive_sec, enabled, created_at, updated_at)
		VALUES (?, ?, 'node', ?, ?, ?, ?, ?, ?, ?, 25, 1, ?, ?)`,
		id, cfg.ID, nodeID, name, nextIP, pub, privEnc, ep, isNAT, now, now)
	if err != nil {
		return Peer{}, err
	}
	return Peer{ID: id, PeerType: "node", NodeID: nodeID, Name: name, OverlayIP: nextIP, PublicKey: pub, Endpoint: ep, IsNAT: isNAT == 1, KeepaliveSec: 25, Enabled: true}, nil
}

func (m *Manager) AddClient(name string) (Peer, error) {
	hub, err := m.EnsureLocalHubPeer()
	if err != nil {
		return Peer{}, err
	}
	cfg, peers, err := m.Topology()
	if err != nil {
		return Peer{}, err
	}
	used := make(map[string]bool)
	for _, p := range peers {
		used[p.OverlayIP] = true
	}
	baseIP, _, _, err := parseIPv4CIDR(cfg.CIDR)
	if err != nil {
		return Peer{}, err
	}
	nextIP, _, err := allocateNextIPv4(cfg.CIDR, used, ipToUint32(baseIP)+201)
	if err != nil {
		return Peer{}, err
	}
	if name == "" {
		name = "admin-client"
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return Peer{}, err
	}
	privEnc, err := m.st.Vault.Encrypt(priv)
	if err != nil {
		return Peer{}, err
	}
	now := time.Now().Unix()
	id := "wgp_" + vault.RandomHex(6)
	_, err = m.st.DB.Exec(`INSERT INTO wg_peers(id, network_id, peer_type, name, overlay_ip, public_key, private_key_enc, endpoint, is_nat, keepalive_sec, enabled, created_at, updated_at)
		VALUES (?, ?, 'client', ?, ?, ?, ?, '', 1, 25, 1, ?, ?)`,
		id, cfg.ID, name, nextIP, pub, privEnc, now, now)
	if err != nil {
		return Peer{}, err
	}
	_ = hub
	_ = m.ReconcileLocal()
	return Peer{ID: id, PeerType: "client", Name: name, OverlayIP: nextIP, PublicKey: pub, KeepaliveSec: 25, Enabled: true}, nil
}

func (m *Manager) ExportClientConf(id, publicEndpointHost string) (string, error) {
	hub, err := m.EnsureLocalHubPeer()
	if err != nil {
		return "", err
	}
	cfg, _, err := m.Topology()
	if err != nil {
		return "", err
	}
	_, _, ones, err := parseIPv4CIDR(cfg.CIDR)
	if err != nil {
		ones = 24
	}
	var name, overlayIP, privEnc string
	if err := m.st.DB.QueryRow(`SELECT name, overlay_ip, private_key_enc FROM wg_peers WHERE id=?`, id).Scan(&name, &overlayIP, &privEnc); err != nil {
		return "", err
	}
	priv, err := m.st.Vault.Decrypt(privEnc)
	if err != nil {
		return "", err
	}
	if publicEndpointHost == "" {
		publicEndpointHost = "YOUR_SERVER_IP"
	}
	conf := fmt.Sprintf(`[Interface]
# %s
PrivateKey = %s
Address = %s/%d
DNS = 1.1.1.1
MTU = %d

[Peer]
# Panel Hub (%s)
PublicKey = %s
AllowedIPs = %s
Endpoint = %s
PersistentKeepalive = 25
`, name, priv, overlayIP, ones, cfg.MTU, hub.Name, hub.PublicKey, cfg.CIDR, net.JoinHostPort(publicEndpointHost, strconv.Itoa(cfg.ListenPort)), )
	return conf, nil
}

// BuildNodeConfig renders a complete wg-quick config for a remote node peer.
func (m *Manager) BuildNodeConfig(nodeID, hubEndpointHost string) (string, string, error) {
	hub, err := m.EnsureLocalHubPeer()
	if err != nil {
		return "", "", err
	}
	cfg, peers, err := m.Topology()
	if err != nil {
		return "", "", err
	}
	_, _, ones, err := parseIPv4CIDR(cfg.CIDR)
	if err != nil {
		ones = 24
	}
	var self *Peer
	for i := range peers {
		if peers[i].NodeID == nodeID && peers[i].Enabled {
			self = &peers[i]
			break
		}
	}
	if self == nil {
		return "", "", fmt.Errorf("wireguard peer not found for node %s", nodeID)
	}
	var privEnc string
	if err := m.st.DB.QueryRow(`SELECT private_key_enc FROM wg_peers WHERE id=?`, self.ID).Scan(&privEnc); err != nil {
		return "", "", err
	}
	priv, err := m.st.Vault.Decrypt(privEnc)
	if err != nil {
		return "", "", err
	}
	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString(fmt.Sprintf("PrivateKey = %s\n", priv))
	sb.WriteString(fmt.Sprintf("Address = %s/%d\n", self.OverlayIP, ones))
	sb.WriteString(fmt.Sprintf("ListenPort = %d\n", cfg.ListenPort))
	sb.WriteString(fmt.Sprintf("MTU = %d\n\n", cfg.MTU))

	sb.WriteString("[Peer]\n")
	sb.WriteString(fmt.Sprintf("# %s\n", hub.Name))
	sb.WriteString(fmt.Sprintf("PublicKey = %s\n", hub.PublicKey))
	sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", cfg.CIDR))
	if hubEndpointHost != "" {
		sb.WriteString(fmt.Sprintf("Endpoint = %s\n", net.JoinHostPort(hubEndpointHost, strconv.Itoa(cfg.ListenPort))))
	}
	sb.WriteString("PersistentKeepalive = 25\n")
	return cfg.Interface, sb.String(), nil
}

var reWGInterface = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)

// ApplyRawConfig writes and activates a WireGuard wg-quick config locally on Linux.
func (m *Manager) ApplyRawConfig(iface, fullConf string, listenPort int, autoFirewall bool) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if !reWGInterface.MatchString(iface) {
		return fmt.Errorf("invalid wireguard interface name: %q", iface)
	}
	if _, err := exec.LookPath("wg"); err != nil {
		return errors.New("wireguard-tools (wg) is not installed on host")
	}
	if autoFirewall && m.prov != nil && listenPort > 0 {
		if _, on, _, ferr := m.prov.FirewallStatus(); ferr == nil && on {
			_ = m.prov.FirewallAddRule("ACCEPT", "UDP", strconv.Itoa(listenPort), "0.0.0.0/0", "wireguard:"+iface)
		}
	}
	_ = os.MkdirAll("/etc/wireguard", 0o700)
	confPath := fmt.Sprintf("/etc/wireguard/%s.conf", iface)
	if err := os.WriteFile(confPath, []byte(fullConf), 0o600); err != nil {
		return err
	}
	if _, err := exec.LookPath("wg-quick"); err == nil {
		_ = exec.Command("systemctl", "enable", "wg-quick@"+iface).Run()
		_ = exec.Command("wg-quick", "down", iface).Run()
		if out, err := exec.Command("wg-quick", "up", iface).CombinedOutput(); err != nil {
			return fmt.Errorf("wg-quick up %s: %s (%w)", iface, strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	return errors.New("wg-quick is not installed on host")
}

func (m *Manager) ReconcileLocal() error {
	cfg, peers, err := m.Topology()
	if err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	if !cfg.Enabled {
		_ = exec.Command("wg-quick", "down", cfg.Interface).Run()
		_ = exec.Command("ip", "link", "delete", "dev", cfg.Interface).Run()
		return nil
	}
	if _, err := exec.LookPath("wg"); err != nil {
		return errors.New("wireguard-tools (wg) is not installed on host")
	}
	var localPrivEnc, localIP string
	for _, p := range peers {
		if p.NodeID == "local" {
			localIP = p.OverlayIP
			_ = m.st.DB.QueryRow(`SELECT private_key_enc FROM wg_peers WHERE id=?`, p.ID).Scan(&localPrivEnc)
			break
		}
	}
	if localPrivEnc == "" {
		return nil
	}
	priv, derr := m.st.Vault.Decrypt(localPrivEnc)
	if derr != nil {
		return derr
	}
	_, _, ones, cerr := parseIPv4CIDR(cfg.CIDR)
	if cerr != nil {
		ones = 24
	}
	if !reWGInterface.MatchString(cfg.Interface) {
		return fmt.Errorf("invalid wireguard interface %q", cfg.Interface)
	}

	_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()
	if cfg.AutoFirewall && m.prov != nil && cfg.ListenPort > 0 {
		if _, on, _, ferr := m.prov.FirewallStatus(); ferr == nil && on {
			_ = m.prov.FirewallAddRule("ACCEPT", "UDP", strconv.Itoa(cfg.ListenPort), "0.0.0.0/0", "wireguard:"+cfg.Interface)
		}
	}

	var wgQuickBuf strings.Builder
	wgQuickBuf.WriteString("[Interface]\n")
	wgQuickBuf.WriteString(fmt.Sprintf("PrivateKey = %s\n", priv))
	wgQuickBuf.WriteString(fmt.Sprintf("Address = %s/%d\n", localIP, ones))
	wgQuickBuf.WriteString(fmt.Sprintf("ListenPort = %d\n", cfg.ListenPort))
	wgQuickBuf.WriteString(fmt.Sprintf("MTU = %d\n\n", cfg.MTU))

	var wgRawBuf strings.Builder
	wgRawBuf.WriteString("[Interface]\n")
	wgRawBuf.WriteString(fmt.Sprintf("PrivateKey = %s\n", priv))
	wgRawBuf.WriteString(fmt.Sprintf("ListenPort = %d\n\n", cfg.ListenPort))

	for _, p := range peers {
		if p.NodeID == "local" || !p.Enabled {
			continue
		}
		var peerBlock strings.Builder
		peerBlock.WriteString("[Peer]\n")
		peerBlock.WriteString(fmt.Sprintf("# %s\n", p.Name))
		peerBlock.WriteString(fmt.Sprintf("PublicKey = %s\n", p.PublicKey))
		peerBlock.WriteString(fmt.Sprintf("AllowedIPs = %s/32\n", p.OverlayIP))
		if p.Endpoint != "" {
			peerBlock.WriteString(fmt.Sprintf("Endpoint = %s\n", p.Endpoint))
		}
		peerBlock.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n\n", p.KeepaliveSec))
		wgQuickBuf.WriteString(peerBlock.String())
		wgRawBuf.WriteString(peerBlock.String())
	}

	confPath := fmt.Sprintf("/etc/wireguard/%s.conf", cfg.Interface)
	_ = os.MkdirAll("/etc/wireguard", 0o700)
	if err := os.WriteFile(confPath, []byte(wgQuickBuf.String()), 0o600); err != nil {
		return err
	}
	if _, err := exec.LookPath("wg-quick"); err == nil {
		_ = exec.Command("systemctl", "enable", "wg-quick@"+cfg.Interface).Run()
	}

	if exec.Command("ip", "link", "show", "dev", cfg.Interface).Run() != nil {
		if out, err := exec.Command("ip", "link", "add", "dev", cfg.Interface, "type", "wireguard").CombinedOutput(); err != nil {
			return fmt.Errorf("ip link add %s: %s (%w)", cfg.Interface, strings.TrimSpace(string(out)), err)
		}
	}
	if out, err := exec.Command("ip", "address", "replace", fmt.Sprintf("%s/%d", localIP, ones), "dev", cfg.Interface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip address replace: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("ip", "link", "set", "mtu", strconv.Itoa(cfg.MTU), "up", "dev", cfg.Interface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip link up: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	rawTmp, err := os.CreateTemp("", "wg-sync-*")
	if err != nil {
		return err
	}
	rawPath := rawTmp.Name()
	_, _ = rawTmp.WriteString(wgRawBuf.String())
	_ = rawTmp.Close()
	defer os.Remove(rawPath)
	if out, err := exec.Command("wg", "syncconf", cfg.Interface, rawPath).CombinedOutput(); err != nil {
		return fmt.Errorf("wg syncconf %s: %s (%w)", cfg.Interface, strings.TrimSpace(string(out)), err)
	}
	return nil
}
