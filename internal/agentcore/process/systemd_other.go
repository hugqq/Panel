//go:build !linux

package process

import (
	"errors"
	"strings"
)

func ListSystemdUnits(showAll bool, q, stateFilter string) ([]ServiceDetail, error) {
	all := []ServiceDetail{
		{Name: "panel-server.service", Load: "loaded", ActiveState: "active", SubState: "running", Desc: "[mock] Panel Server", Active: true, Enabled: true, UnitFileState: "enabled"},
		{Name: "docker.service", Load: "loaded", ActiveState: "active", SubState: "running", Desc: "[mock] Docker Daemon", Active: true, Enabled: true, UnitFileState: "enabled"},
	}
	qLow := strings.ToLower(strings.TrimSpace(q))
	sf := strings.ToLower(strings.TrimSpace(stateFilter))
	var out []ServiceDetail
	for _, s := range all {
		if sf != "" && sf != "all" && s.ActiveState != sf {
			continue
		}
		if qLow != "" && !strings.Contains(strings.ToLower(s.Name), qLow) {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func GetUnitFile(name string) (string, error) {
	if err := ValidateUnitName(name); err != nil {
		return "", err
	}
	return "# [mock] /etc/systemd/system/" + name + "\n[Unit]\nDescription=Mock Service\n", nil
}

func RunServiceAction(name, action string) error {
	if action == "daemon-reload" {
		return nil
	}
	if err := ValidateUnitName(name); err != nil {
		return err
	}
	switch action {
	case "start", "stop", "restart", "reload", "enable", "disable":
		return nil
	default:
		return errors.New("unsupported service action")
	}
}

func QueryJournal(opts JournalQuery) (string, error) {
	if _, err := BuildJournalArgs(opts); err != nil {
		return "", err
	}
	sample := "Dec 17 21:00:00 panel-dev panel-server[1]: [mock] journalctl is available on Linux hosts"
	return FilterJournalLines(sample, opts.Grep), nil
}
