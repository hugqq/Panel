package dbclient

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"panel/internal/agentcore/hostsys"
)

var reDangerousSQLMeta = regexp.MustCompile(`(?im)^\s*(\\!|\\copy|\\i|\\o|\\w|system\b|source\b)`)

func (m *Manager) ExecSQL(serverID, dbName, query string) (string, int64, error) {
	query = strings.TrimSpace(query)
	if query == "" || len(query) > 16384 {
		return "", 0, errors.New("query must be 1..16384 bytes")
	}
	if reDangerousSQLMeta.MatchString(query) {
		return "", 0, errors.New("meta-commands (\\!, \\copy, \\i, system, source) are blocked for security")
	}
	var eng, host, admUser, pwEnc, deployMode, cid string
	var port int
	if err := m.st.DB.QueryRow(
		`SELECT engine, host, port, admin_user, admin_password_enc, deploy_mode, container_id FROM db_servers WHERE id=?`,
		serverID,
	).Scan(&eng, &host, &port, &admUser, &pwEnc, &deployMode, &cid); err != nil {
		return "", 0, fmt.Errorf("database server not found: %w", err)
	}
	if eng != "postgresql" && eng != "mysql" && eng != "mariadb" {
		return "", 0, fmt.Errorf("SQL console is not supported for %s", eng)
	}

	start := time.Now()
	if runtime.GOOS != "linux" || hostsys.ForceMock {
		return "id | name\n---+-----\n1  | mock-row\n(1 row)\n", time.Since(start).Milliseconds(), nil
	}
	if deployMode != "native" && deployMode != "external" && deployMode != "container" && cid == "" {
		return "", 0, errors.New("SQL console requires a container, native, or external instance")
	}

	pw, _ := m.st.Vault.Decrypt(pwEnc)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	dbName = strings.TrimSpace(dbName)
	execQuery := query
	switch eng {
	case "postgresql":
		execQuery = "SET statement_timeout = 15000;\n" + query
	case "mysql":
		execQuery = "SET SESSION max_execution_time = 15000;\n" + query
	}
	if deployMode == "native" || deployMode == "external" {
		ch := connectHost(host)
		pStr := strconv.Itoa(port)
		switch eng {
		case "postgresql":
			args := []string{"-h", ch, "-p", pStr, "-U", admUser}
			if dbName != "" {
				args = append(args, "-d", dbName)
			}
			cmd = exec.CommandContext(ctx, "psql", args...)
			cmd.Env = append(os.Environ(), "PGPASSWORD="+pw)
		case "mysql":
			args := []string{"-h", ch, "-P", pStr, "-u" + admUser}
			if dbName != "" {
				args = append(args, dbName)
			}
			cmd = exec.CommandContext(ctx, "mysql", args...)
			if pw != "" {
				cmd.Env = append(os.Environ(), "MYSQL_PWD="+pw)
			}
		case "mariadb":
			args := []string{"-h", ch, "-P", pStr, "-u" + admUser}
			if dbName != "" {
				args = append(args, dbName)
			}
			cmd = exec.CommandContext(ctx, "mariadb", args...)
			if pw != "" {
				cmd.Env = append(os.Environ(), "MYSQL_PWD="+pw)
			}
		}
	} else {
		cname := cid
		if cname == "" {
			cname = fmt.Sprintf("panel-%s-%d", eng, port)
		}
		switch eng {
		case "postgresql":
			args := []string{"exec", "-i", "-e", "PGPASSWORD=" + pw, cname, "psql", "-U", admUser}
			if dbName != "" {
				args = append(args, "-d", dbName)
			}
			cmd = exec.CommandContext(ctx, "docker", args...)
		case "mysql":
			args := []string{"exec", "-i", "-e", "MYSQL_PWD=" + pw, cname, "mysql", "-u" + admUser}
			if dbName != "" {
				args = append(args, dbName)
			}
			cmd = exec.CommandContext(ctx, "docker", args...)
		case "mariadb":
			args := []string{"exec", "-i", "-e", "MYSQL_PWD=" + pw, cname, "mariadb", "-u" + admUser}
			if dbName != "" {
				args = append(args, dbName)
			}
			cmd = exec.CommandContext(ctx, "docker", args...)
		}
	}
	cmd.Stdin = strings.NewReader(execQuery + "\n")
	out, err := cmd.CombinedOutput()
	if len(out) > 256*1024 {
		out = out[:256*1024]
	}
	return string(out), time.Since(start).Milliseconds(), err
}

func validateSQLitePath(rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || strings.Contains(p, "..") {
		return "", errors.New("invalid sqlite file path")
	}
	ext := strings.ToLower(filepath.Ext(p))
	if ext != ".db" && ext != ".sqlite" && ext != ".sqlite3" {
		return "", errors.New("file extension must be .db, .sqlite, or .sqlite3")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("sqlite file not found")
	}
	if info.Size() > 200*1024*1024 {
		return "", errors.New("sqlite file exceeds 200MB limit")
	}
	return abs, nil
}

func openSQLiteFile(absPath string, readOnly bool) (*sql.DB, error) {
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	slashPath := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	u := url.URL{
		Scheme:   "file",
		Path:     slashPath,
		RawQuery: "mode=" + mode + "&_pragma=busy_timeout(3000)",
	}
	return sql.Open("sqlite", u.String())
}

func scanRowsToMaps(rows *sql.Rows, limit int) ([]string, []map[string]any, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	out := make([]map[string]any, 0)
	for rows.Next() {
		if len(out) >= limit {
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return cols, out, err
		}
		row := make(map[string]any, len(cols))
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				row[c] = string(b)
			} else {
				row[c] = v
			}
		}
		out = append(out, row)
	}
	return cols, out, nil
}

func (m *Manager) SQLiteInspect(filePath, table string, limit int) (map[string]any, error) {
	abs, err := validateSQLitePath(filePath)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	db, err := openSQLiteFile(abs, true)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	tables := make([]string, 0)
	tableSet := make(map[string]bool)
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			tables = append(tables, name)
			tableSet[name] = true
		}
	}
	_ = rows.Close()

	res := map[string]any{
		"path":    abs,
		"tables":  tables,
		"columns": []string{},
		"rows":    []map[string]any{},
		"total":   0,
	}

	table = strings.TrimSpace(table)
	if table == "" && len(tables) > 0 {
		table = tables[0]
	}
	if table != "" {
		if !tableSet[table] {
			return nil, fmt.Errorf("table %q not found", table)
		}
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		var total int64
		_ = db.QueryRow(`SELECT COUNT(1) FROM ` + quoted).Scan(&total)
		qRows, err := db.Query(fmt.Sprintf(`SELECT * FROM %s LIMIT ?`, quoted), limit)
		if err != nil {
			return nil, err
		}
		cols, data, serr := scanRowsToMaps(qRows, limit)
		_ = qRows.Close()
		if serr != nil {
			return nil, serr
		}
		res["table"] = table
		res["total"] = total
		res["columns"] = cols
		res["rows"] = data
	}
	return res, nil
}

func (m *Manager) SQLiteQuery(filePath, query string, readOnly bool) (map[string]any, error) {
	abs, err := validateSQLitePath(filePath)
	if err != nil {
		return nil, err
	}
	query = strings.TrimSpace(query)
	if query == "" || len(query) > 16384 {
		return nil, errors.New("query must be 1..16384 bytes")
	}
	db, err := openSQLiteFile(abs, readOnly)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	start := time.Now()
	upper := strings.ToUpper(query)
	isQuery := strings.HasPrefix(upper, "SELECT") ||
		strings.HasPrefix(upper, "PRAGMA") ||
		strings.HasPrefix(upper, "EXPLAIN") ||
		strings.HasPrefix(upper, "WITH")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if isQuery {
		qRows, err := db.QueryContext(ctx, query)
		if err != nil {
			return nil, err
		}
		cols, data, serr := scanRowsToMaps(qRows, 200)
		_ = qRows.Close()
		if serr != nil {
			return nil, serr
		}
		return map[string]any{
			"columns":     cols,
			"rows":        data,
			"row_count":   len(data),
			"duration_ms": time.Since(start).Milliseconds(),
		}, nil
	}

	if readOnly {
		return nil, errors.New("write statements are blocked in read-only mode")
	}
	execRes, err := db.ExecContext(ctx, query)
	if err != nil {
		return nil, err
	}
	aff, _ := execRes.RowsAffected()
	return map[string]any{
		"columns":       []string{},
		"rows":          []map[string]any{},
		"rows_affected": aff,
		"duration_ms":   time.Since(start).Milliseconds(),
	}, nil
}
