package dbclient

import (
	"strings"
	"testing"
)

func TestBuildPostgresCreateDBSQL(t *testing.T) {
	sql := buildPostgresCreateDBSQL("app_db", "app_user", "P@ss'$$word")
	if !strings.Contains(sql, "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user')") {
		t.Fatalf("expected idempotent role check, got:\n%s", sql)
	}
	if !strings.Contains(sql, "'P@ss''$$word'") {
		t.Fatalf("expected escaped single quote in password, got:\n%s", sql)
	}
	if strings.HasPrefix(sql, "DO $$\n") {
		t.Fatalf("expected non-$$ dollar-quote tag to avoid collision, got:\n%s", sql)
	}
	endIdx := strings.Index(sql, "END\n")
	createIdx := strings.Index(sql, `CREATE DATABASE "app_db" OWNER "app_user";`)
	if endIdx < 0 || createIdx <= endIdx {
		t.Fatalf("expected CREATE DATABASE as separate top-level statement after DO block, got:\n%s", sql)
	}
}
