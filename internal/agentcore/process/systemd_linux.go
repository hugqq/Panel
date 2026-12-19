//go:build linux

package process

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func ListSystemdUnits(showAll bool, q, stateFilter string) ([]ServiceDetail, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain").Output()
	if err != nil {
		return []ServiceDetail{}, err
	}
	ufOut, _ := exec.CommandContext(ctx, "systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend", "--plain").Output()
	enabledMap := ParseUnitFiles(string(ufOut))
	return ParseSystemctlUnits(string(out), enabledMap, showAll, q, stateFilter), nil
}

func GetUnitFile(name string) (string, error) {
	if err := ValidateUnitName(name); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "cat", strings.TrimSpace(name), "--no-pager").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl cat %s: %s (%w)", name, strings.TrimSpace(string(out)), err)
	}
	return string(out), nil
}

func RunServiceAction(name, action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "daemon-reload" {
		out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl daemon-reload: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	if err := ValidateUnitName(name); err != nil {
		return err
	}
	switch act {
	case "start", "stop", "restart", "reload", "enable", "disable":
		out, err := exec.CommandContext(ctx, "systemctl", act, strings.TrimSpace(name)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s %s: %s (%w)", act, name, strings.TrimSpace(string(out)), err)
		}
		return nil
	default:
		return errors.New("unsupported service action")
	}
}

func QueryJournal(opts JournalQuery) (string, error) {
	args, err := BuildJournalArgs(opts)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, jerr := exec.CommandContext(ctx, "journalctl", args...).CombinedOutput()
	txt := FilterJournalLines(string(out), opts.Grep)
	if jerr != nil && strings.TrimSpace(txt) == "" {
		return "", fmt.Errorf("journalctl: %w", jerr)
	}
	return txt, nil
}
