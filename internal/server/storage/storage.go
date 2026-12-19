package storage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"panel/internal/server/proxyhttp"
	"panel/internal/store"
)

const maxS3SinglePutBytes = int64(4500) * 1024 * 1024 // 4.5 GiB

type targetRow struct {
	ID     string
	Type   string
	Config map[string]string
}

func loadTarget(st *store.Store, storageID string) (*targetRow, error) {
	q := `SELECT id, type, config_enc FROM storage_targets WHERE id=?`
	var args []any
	if storageID == "" {
		q = `SELECT id, type, config_enc FROM storage_targets ORDER BY is_default DESC, created_at DESC LIMIT 1`
	} else {
		args = append(args, storageID)
	}
	var id, tp, enc string
	if err := st.DB.QueryRow(q, args...).Scan(&id, &tp, &enc); err != nil {
		return nil, err
	}
	dec, derr := st.Vault.Decrypt(enc)
	if derr != nil {
		return nil, fmt.Errorf("decrypt storage config %s: %w", id, derr)
	}
	cfg := make(map[string]string)
	if strings.TrimSpace(dec) != "" {
		if uerr := json.Unmarshal([]byte(dec), &cfg); uerr != nil {
			return nil, fmt.Errorf("parse storage config %s: %w", id, uerr)
		}
	}
	return &targetRow{ID: id, Type: tp, Config: cfg}, nil
}

func encodeS3Key(key string) string {
	parts := strings.Split(strings.TrimLeft(key, "/"), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// Upload copies or uploads localFile to the configured storage target.
func Upload(st *store.Store, storageID, localFile, objectName string) (resolvedID, remotePath string, err error) {
	t, err := loadTarget(st, storageID)
	if err != nil {
		if storageID == "" {
			return "st_local", localFile, nil
		}
		return storageID, "", err
	}
	if objectName == "" {
		objectName = filepath.Base(localFile)
	}
	switch t.Type {
	case "local":
		dir := t.Config["path"]
		if dir == "" {
			dir = filepath.Join(st.DataDir, "backups")
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return t.ID, "", err
		}
		dst := filepath.Join(dir, filepath.Base(objectName))
		if filepath.Clean(dst) != filepath.Clean(localFile) {
			if err := copyFile(localFile, dst); err != nil {
				return t.ID, "", err
			}
		}
		return t.ID, dst, nil
	case "s3":
		ep := strings.TrimRight(t.Config["endpoint"], "/")
		bucket := strings.Trim(t.Config["bucket"], "/")
		if ep == "" || bucket == "" {
			return t.ID, "", errors.New("s3 endpoint and bucket are required")
		}
		fi, serr := os.Stat(localFile)
		if serr == nil && fi.Size() > maxS3SinglePutBytes {
			return t.ID, "", fmt.Errorf("backup exceeds 4.5 GiB single-PUT S3 limit (%d bytes)", fi.Size())
		}
		prefix := strings.Trim(t.Config["prefix"], "/")
		key := strings.TrimLeft(objectName, "/")
		if prefix != "" {
			key = prefix + "/" + key
		}
		u := fmt.Sprintf("%s/%s/%s", ep, url.PathEscape(bucket), encodeS3Key(key))
		if err := s3SignAndDo(st, "PUT", u, localFile, t.Config["region"], t.Config["access_key"], t.Config["secret_key"]); err != nil {
			return t.ID, "", err
		}
		return t.ID, u, nil
	case "webdav":
		base := strings.TrimRight(t.Config["url"], "/")
		if base == "" {
			return t.ID, "", errors.New("webdav url required")
		}
		u := base + "/" + url.PathEscape(filepath.Base(objectName))
		f, err := os.Open(localFile)
		if err != nil {
			return t.ID, "", err
		}
		defer f.Close()
		fi, _ := f.Stat()
		req, err := http.NewRequest("PUT", u, f)
		if err != nil {
			return t.ID, "", err
		}
		if fi != nil {
			req.ContentLength = fi.Size()
		}
		if t.Config["username"] != "" {
			req.SetBasicAuth(t.Config["username"], t.Config["password"])
		}
		resp, err := proxyhttp.Client(st, 5*time.Minute).Do(req)
		if err != nil {
			return t.ID, "", err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			return t.ID, "", fmt.Errorf("webdav PUT HTTP %d", resp.StatusCode)
		}
		return t.ID, u, nil
	case "sftp":
		remoteDir := strings.TrimRight(t.Config["remote_dir"], "/")
		if remoteDir == "" {
			remoteDir = "/tmp/panel-backups"
		}
		remoteFile := path.Clean(remoteDir + "/" + path.Base(objectName))
		if err := sftpUploadV3(st, t.Config, localFile, remoteFile); err != nil {
			return t.ID, "", err
		}
		host := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(t.Config["host"]), "["), "]")
		return t.ID, fmt.Sprintf("sftp://%s%s", host, remoteFile), nil
	default:
		return t.ID, "", fmt.Errorf("unsupported storage type: %s", t.Type)
	}
}

// EnforceRetention deletes oldest backup records and remote objects exceeding keepCount.
// Records are always scoped to nodeID (defaulting to "local") and, when sourceID is non-empty, (node_id, category, source_id).
func EnforceRetention(st *store.Store, nodeID, category, sourceID string, keepCount int) {
	if keepCount <= 0 {
		keepCount = 7
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	var q string
	var args []any
	if strings.TrimSpace(sourceID) != "" {
		q = `SELECT id, storage_id, object_path FROM backup_records WHERE node_id=? AND category=? AND source_id=? AND status='success' ORDER BY created_at DESC LIMIT -1 OFFSET ?`
		args = []any{nodeID, category, sourceID, keepCount}
	} else {
		q = `SELECT id, storage_id, object_path FROM backup_records WHERE node_id=? AND category=? AND status='success' ORDER BY created_at DESC LIMIT -1 OFFSET ?`
		args = []any{nodeID, category, keepCount}
	}
	rows, err := st.DB.Query(q, args...)
	if err != nil {
		return
	}
	type stale struct {
		id, sid, obj string
	}
	var list []stale
	for rows.Next() {
		var s stale
		if rows.Scan(&s.id, &s.sid, &s.obj) == nil {
			list = append(list, s)
		}
	}
	_ = rows.Close()
	for _, s := range list {
		_ = DeleteObject(st, s.sid, s.obj)
		_, _ = st.DB.Exec(`DELETE FROM backup_records WHERE id=?`, s.id)
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, in)
	if err := out.Close(); err != nil && cerr == nil {
		cerr = err
	}
	return cerr
}

// s3SignAndDo performs AWS Signature V4 S3 requests cleanly with stdlib crypto.
func s3SignAndDo(st *store.Store, method, rawURL, filePath, region, accessKey, secretKey string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if region == "" {
		region = "auto"
	}
	var body io.Reader
	var contentLen int64
	payloadHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if filePath != "" {
		f, err := os.Open(filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		payloadHash = hex.EncodeToString(h.Sum(nil))
		contentLen = n
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		body = f
	}

	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		return err
	}
	if contentLen > 0 {
		req.ContentLength = contentLen
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("Host", u.Host)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	canonicalURI := u.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonQuery := u.Query().Encode()
	hdrMap := map[string]string{
		"host":                 u.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	keys := make([]string, 0, len(hdrMap))
	for k := range hdrMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonHdrs strings.Builder
	for _, k := range keys {
		canonHdrs.WriteString(k + ":" + hdrMap[k] + "\n")
	}
	signedHdrs := strings.Join(keys, ";")
	canonReq := strings.Join([]string{method, canonicalURI, canonQuery, canonHdrs.String(), signedHdrs, payloadHash}, "\n")
	canonHash := sha256HexBytes([]byte(canonReq))

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	strToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, canonHash)

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, strToSign))

	authHdr := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", accessKey, scope, signedHdrs, sig)
	req.Header.Set("Authorization", authHdr)

	resp, err := proxyhttp.Client(st, 10*time.Minute).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("s3 %s HTTP %d: %s", method, resp.StatusCode, string(msg))
	}
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
