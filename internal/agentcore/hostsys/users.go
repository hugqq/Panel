package hostsys

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"panel/internal/store"
)

var reUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

var protectedUsers = map[string]bool{
	"root":     true,
	"nobody":   true,
	"sync":     true,
	"shutdown": true,
	"halt":     true,
	"www-data": true,
	"daemon":   true,
}

type OSUser struct {
	Username string   `json:"username"`
	UID      int      `json:"uid"`
	GID      int      `json:"gid"`
	Comment  string   `json:"comment"`
	Home     string   `json:"home"`
	Shell    string   `json:"shell"`
	Groups   []string `json:"groups"`
	IsSudo   bool     `json:"is_sudo"`
	Locked   bool     `json:"locked"`
	IsSystem bool     `json:"is_system"`
}

type OSGroup struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members"`
}

type LoginRecord struct {
	User string `json:"user"`
	TTY  string `json:"tty"`
	From string `json:"from"`
	Time string `json:"time"`
	Raw  string `json:"raw"`
}

type UsersOverview struct {
	Users        []OSUser      `json:"users"`
	Groups       []OSGroup     `json:"groups"`
	ActiveLogins []LoginRecord `json:"active_logins"`
	RecentLogins []LoginRecord `json:"recent_logins"`
}

type CreateUserReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Comment  string `json:"comment"`
	Shell    string `json:"shell"`
	Sudo     bool   `json:"sudo"`
}

type UpdateUserReq struct {
	Password string `json:"password"`
	Shell    string `json:"shell"`
	Sudo     *bool  `json:"sudo"`
	Locked   *bool  `json:"locked"`
}

func validateUsername(u string) error {
	if !reUsername.MatchString(u) {
		return errors.New("invalid username (must match ^[a-z_][a-z0-9_-]{0,30}$)")
	}
	return nil
}

func validateShell(sh string) error {
	if sh == "" {
		return nil
	}
	if !strings.HasPrefix(sh, "/") || len(sh) > 64 || strings.ContainsAny(sh, " \t\r\n;|&$`\"'\\") {
		return errors.New("invalid shell path")
	}
	return nil
}

func mockUsersPath(st *store.Store) string {
	dir := filepath.Join(st.DataDir, "mock_etc")
	_ = os.MkdirAll(dir, 0o755)
	return filepath.Join(dir, "users.json")
}

func loadMockUsers(st *store.Store) UsersOverview {
	p := mockUsersPath(st)
	if raw, err := os.ReadFile(p); err == nil {
		var ov UsersOverview
		if json.Unmarshal(raw, &ov) == nil && len(ov.Users) > 0 {
			return ov
		}
	}
	ov := UsersOverview{
		Users: []OSUser{
			{Username: "root", UID: 0, GID: 0, Comment: "root", Home: "/root", Shell: "/bin/bash", Groups: []string{"root"}, IsSudo: true},
			{Username: "ubuntu", UID: 1000, GID: 1000, Comment: "Ubuntu", Home: "/home/ubuntu", Shell: "/bin/bash", Groups: []string{"ubuntu", "sudo"}, IsSudo: true},
			{Username: "www-data", UID: 33, GID: 33, Comment: "www-data", Home: "/var/www", Shell: "/usr/sbin/nologin", Groups: []string{"www-data"}, IsSystem: true},
		},
		Groups: []OSGroup{
			{Name: "root", GID: 0, Members: []string{"root"}},
			{Name: "sudo", GID: 27, Members: []string{"ubuntu"}},
			{Name: "ubuntu", GID: 1000, Members: []string{"ubuntu"}},
		},
		ActiveLogins: []LoginRecord{
			{User: "root", TTY: "pts/0", From: "127.0.0.1", Time: "mock active", Raw: "root pts/0 127.0.0.1"},
		},
		RecentLogins: []LoginRecord{
			{User: "root", TTY: "pts/0", From: "127.0.0.1", Time: "mock session", Raw: "root pts/0 127.0.0.1 still logged in"},
		},
	}
	saveMockUsers(st, ov)
	return ov
}

func saveMockUsers(st *store.Store, ov UsersOverview) {
	b, _ := json.MarshalIndent(ov, "", "  ")
	_ = os.WriteFile(mockUsersPath(st), b, 0o644)
}

func ListUsers(st *store.Store) (UsersOverview, error) {
	if isMockMode() {
		return loadMockUsers(st), nil
	}

	groupRaw, err := os.ReadFile("/etc/group")
	if err != nil {
		return UsersOverview{}, err
	}
	groups := make([]OSGroup, 0)
	gidToName := make(map[int]string)
	userGroups := make(map[string][]string)

	for _, line := range strings.Split(string(groupRaw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		gid, _ := strconv.Atoi(parts[2])
		var members []string
		if parts[3] != "" {
			for _, m := range strings.Split(parts[3], ",") {
				m = strings.TrimSpace(m)
				if m != "" {
					members = append(members, m)
					userGroups[m] = append(userGroups[m], parts[0])
				}
			}
		}
		gidToName[gid] = parts[0]
		groups = append(groups, OSGroup{Name: parts[0], GID: gid, Members: members})
	}

	lockedMap := readLockedUsers()
	passwdRaw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return UsersOverview{}, err
	}
	users := make([]OSUser, 0)
	for _, line := range strings.Split(string(passwdRaw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(parts[2])
		gid, _ := strconv.Atoi(parts[3])
		uname := parts[0]

		seen := make(map[string]bool)
		var grps []string
		if pg := gidToName[gid]; pg != "" {
			seen[pg] = true
			grps = append(grps, pg)
		}
		for _, g := range userGroups[uname] {
			if !seen[g] {
				seen[g] = true
				grps = append(grps, g)
			}
		}
		isSudo := uid == 0 || seen["sudo"] || seen["wheel"]
		users = append(users, OSUser{
			Username: uname,
			UID:      uid,
			GID:      gid,
			Comment:  strings.SplitN(parts[4], ",", 2)[0],
			Home:     parts[5],
			Shell:    parts[6],
			Groups:   grps,
			IsSudo:   isSudo,
			Locked:   lockedMap[uname],
			IsSystem: uid < 1000 && uid != 0,
		})
	}

	sort.Slice(users, func(i, j int) bool { return users[i].UID < users[j].UID })
	sort.Slice(groups, func(i, j int) bool { return groups[i].GID < groups[j].GID })

	return UsersOverview{
		Users:        users,
		Groups:       groups,
		ActiveLogins: parseWho(),
		RecentLogins: parseLast(),
	}, nil
}

func readLockedUsers() map[string]bool {
	out := make(map[string]bool)
	raw, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) >= 2 && (strings.HasPrefix(parts[1], "!") || strings.HasPrefix(parts[1], "*")) {
			out[parts[0]] = true
		}
	}
	return out
}

func parseWho() []LoginRecord {
	out := make([]LoginRecord, 0)
	b, err := exec.Command("who").Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		from := "-"
		if idx := strings.LastIndex(line, "("); idx >= 0 {
			from = strings.TrimSuffix(strings.TrimSpace(line[idx+1:]), ")")
		}
		out = append(out, LoginRecord{
			User: fields[0],
			TTY:  fields[1],
			Time: strings.Join(fields[2:minInt(len(fields), 4)], " "),
			From: from,
			Raw:  line,
		})
	}
	return out
}

func parseLast() []LoginRecord {
	out := make([]LoginRecord, 0)
	b, err := exec.Command("last", "-n", "20", "-F").Output()
	if err != nil {
		b, _ = exec.Command("last", "-n", "20").Output()
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "wtmp begins") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		out = append(out, LoginRecord{
			User: fields[0],
			TTY:  fields[1],
			From: fields[2],
			Time: strings.Join(fields[3:minInt(len(fields), 7)], " "),
			Raw:  line,
		})
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func detectSudoGroup() string {
	raw, err := os.ReadFile("/etc/group")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "sudo:") {
				return "sudo"
			}
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "wheel:") {
				return "wheel"
			}
		}
	}
	return "sudo"
}

func CreateUser(st *store.Store, req CreateUserReq) error {
	req.Username = strings.TrimSpace(req.Username)
	req.Shell = strings.TrimSpace(req.Shell)
	req.Comment = strings.TrimSpace(req.Comment)
	if err := validateUsername(req.Username); err != nil {
		return err
	}
	if req.Shell == "" {
		req.Shell = "/bin/bash"
	}
	if err := validateShell(req.Shell); err != nil {
		return err
	}
	if strings.ContainsAny(req.Comment, "\r\n:") {
		return errors.New("invalid comment")
	}

	if isMockMode() {
		ov := loadMockUsers(st)
		maxUID := 1000
		for _, u := range ov.Users {
			if u.Username == req.Username {
				return fmt.Errorf("user %s already exists", req.Username)
			}
			if u.UID >= maxUID && u.UID < 65000 {
				maxUID = u.UID + 1
			}
		}
		grps := []string{req.Username}
		if req.Sudo {
			grps = append(grps, "sudo")
		}
		ov.Users = append(ov.Users, OSUser{
			Username: req.Username,
			UID:      maxUID,
			GID:      maxUID,
			Comment:  req.Comment,
			Home:     "/home/" + req.Username,
			Shell:    req.Shell,
			Groups:   grps,
			IsSudo:   req.Sudo,
		})
		saveMockUsers(st, ov)
		return nil
	}

	args := []string{"-m", "-s", req.Shell}
	if req.Comment != "" {
		args = append(args, "-c", req.Comment)
	}
	args = append(args, req.Username)
	if out, err := exec.Command("useradd", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("useradd: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	if req.Password != "" {
		if err := setLinuxUserPassword(req.Username, req.Password); err != nil {
			return err
		}
	}
	if req.Sudo {
		sg := detectSudoGroup()
		if out, err := exec.Command("usermod", "-aG", sg, req.Username).CombinedOutput(); err != nil {
			return fmt.Errorf("usermod sudo: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

func setLinuxUserPassword(username, password string) error {
	if strings.ContainsAny(password, "\r\n") {
		return errors.New("password cannot contain newlines")
	}
	cmd := exec.Command("chpasswd")
	cmd.Stdin = strings.NewReader(username + ":" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("chpasswd: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func UpdateUser(st *store.Store, username string, req UpdateUserReq) error {
	username = strings.TrimSpace(username)
	req.Shell = strings.TrimSpace(req.Shell)
	if err := validateUsername(username); err != nil {
		return err
	}
	if err := validateShell(req.Shell); err != nil {
		return err
	}
	if req.Locked != nil && *req.Locked && protectedUsers[username] {
		return errors.New("cannot lock protected system user")
	}

	if isMockMode() {
		ov := loadMockUsers(st)
		found := false
		for i := range ov.Users {
			if ov.Users[i].Username == username {
				found = true
				if req.Shell != "" {
					ov.Users[i].Shell = req.Shell
				}
				if req.Sudo != nil {
					ov.Users[i].IsSudo = *req.Sudo
				}
				if req.Locked != nil {
					ov.Users[i].Locked = *req.Locked
				}
				break
			}
		}
		if !found {
			return fmt.Errorf("user %s not found", username)
		}
		saveMockUsers(st, ov)
		return nil
	}

	if req.Shell != "" {
		if out, err := exec.Command("usermod", "-s", req.Shell, username).CombinedOutput(); err != nil {
			return fmt.Errorf("usermod shell: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	if req.Sudo != nil && username != "root" {
		sg := detectSudoGroup()
		if *req.Sudo {
			if out, err := exec.Command("usermod", "-aG", sg, username).CombinedOutput(); err != nil {
				return fmt.Errorf("usermod +sudo: %s (%w)", strings.TrimSpace(string(out)), err)
			}
		} else {
			_, _ = exec.Command("gpasswd", "-d", username, sg).CombinedOutput()
		}
	}
	if req.Password != "" {
		if err := setLinuxUserPassword(username, req.Password); err != nil {
			return err
		}
	}
	if req.Locked != nil {
		flag := "-U"
		if *req.Locked {
			flag = "-L"
		}
		if out, err := exec.Command("usermod", flag, username).CombinedOutput(); err != nil {
			return fmt.Errorf("usermod lock: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

func DeleteUser(st *store.Store, username string, removeHome bool) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	if protectedUsers[username] {
		return fmt.Errorf("cannot delete protected user %s", username)
	}

	if isMockMode() {
		ov := loadMockUsers(st)
		next := make([]OSUser, 0, len(ov.Users))
		found := false
		for _, u := range ov.Users {
			if u.Username == username {
				found = true
				continue
			}
			next = append(next, u)
		}
		if !found {
			return fmt.Errorf("user %s not found", username)
		}
		ov.Users = next
		saveMockUsers(st, ov)
		return nil
	}

	args := []string{}
	if removeHome {
		args = append(args, "-r")
	}
	args = append(args, username)
	if out, err := exec.Command("userdel", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("userdel: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}
