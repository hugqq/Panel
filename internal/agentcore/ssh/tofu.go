package sshmgr

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"panel/internal/store"
)

type KnownHostItem struct {
	HostPort    string `json:"host_port"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	FirstSeenAt int64  `json:"first_seen_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
}

func normalizeSSHHostPort(hostname string) string {
	return strings.ToLower(strings.TrimSpace(hostname))
}

// NewTOFUHostKeyCallback verifies SSH host keys using Trust-On-First-Use persisted in SQLite.
func NewTOFUHostKeyCallback(st *store.Store) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if key == nil {
			return errors.New("missing remote SSH host key")
		}
		hp := normalizeSSHHostPort(hostname)
		if hp == "" && remote != nil {
			hp = normalizeSSHHostPort(remote.String())
		}
		if hp == "" {
			return errors.New("empty SSH host identifier")
		}
		fp := ssh.FingerprintSHA256(key)
		kt := key.Type()
		now := time.Now().Unix()

		if st == nil || st.DB == nil {
			return errors.New("SSH known_hosts store unavailable")
		}

		var storedFP, storedType string
		err := st.DB.QueryRow(`SELECT fingerprint, key_type FROM ssh_known_hosts WHERE host_port=?`, hp).Scan(&storedFP, &storedType)
		if errors.Is(err, sql.ErrNoRows) {
			_, ierr := st.DB.Exec(
				`INSERT INTO ssh_known_hosts(host_port, key_type, fingerprint, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?)`,
				hp, kt, fp, now, now,
			)
			return ierr
		}
		if err != nil {
			return fmt.Errorf("lookup ssh_known_hosts: %w", err)
		}
		if storedFP != fp {
			return fmt.Errorf("SSH host key mismatch for %s (possible MITM): stored %s (%s), got %s (%s)", hp, storedFP, storedType, fp, kt)
		}
		_, _ = st.DB.Exec(`UPDATE ssh_known_hosts SET last_seen_at=? WHERE host_port=?`, now, hp)
		return nil
	}
}

func (m *Manager) ListKnownHosts() ([]KnownHostItem, error) {
	rows, err := m.st.DB.Query(`SELECT host_port, key_type, fingerprint, first_seen_at, last_seen_at FROM ssh_known_hosts ORDER BY last_seen_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]KnownHostItem, 0)
	for rows.Next() {
		var it KnownHostItem
		if rows.Scan(&it.HostPort, &it.KeyType, &it.Fingerprint, &it.FirstSeenAt, &it.LastSeenAt) == nil {
			out = append(out, it)
		}
	}
	return out, nil
}

func (m *Manager) ResetKnownHost(hostPort string) error {
	hp := normalizeSSHHostPort(hostPort)
	if hp == "" {
		return errors.New("host_port is required")
	}
	_, err := m.st.DB.Exec(`DELETE FROM ssh_known_hosts WHERE host_port=?`, hp)
	return err
}
