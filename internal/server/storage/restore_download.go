package storage

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"panel/internal/server/proxyhttp"
	"panel/internal/store"
)

// TestTarget verifies read/write/delete connectivity against a storage target.
func TestTarget(st *store.Store, storageID string) error {
	t, err := loadTarget(st, storageID)
	if err != nil {
		return err
	}
	probeName := fmt.Sprintf(".panel-probe-%d.txt", time.Now().UnixNano())
	tmpFile := filepath.Join(os.TempDir(), probeName)
	if err := os.WriteFile(tmpFile, []byte("panel-storage-probe"), 0o600); err != nil {
		return err
	}
	defer os.Remove(tmpFile)

	_, remoteObj, uerr := Upload(st, t.ID, tmpFile, probeName)
	if uerr != nil {
		_, _ = st.DB.Exec(`UPDATE storage_targets SET status='error', updated_at=? WHERE id=?`, time.Now().Unix(), t.ID)
		return uerr
	}
	if derr := DeleteObject(st, t.ID, remoteObj); derr != nil {
		_, _ = st.DB.Exec(`UPDATE storage_targets SET status='error', updated_at=? WHERE id=?`, time.Now().Unix(), t.ID)
		return fmt.Errorf("upload ok, cleanup failed: %w", derr)
	}
	_, _ = st.DB.Exec(`UPDATE storage_targets SET status='ok', updated_at=? WHERE id=?`, time.Now().Unix(), t.ID)
	return nil
}

// DownloadToFile retrieves an object from storageID into localDest.
func DownloadToFile(st *store.Store, storageID, objectPath, localDest string) error {
	t, err := loadTarget(st, storageID)
	if err != nil {
		if _, serr := os.Stat(objectPath); serr == nil {
			return copyFile(objectPath, localDest)
		}
		return err
	}
	switch t.Type {
	case "local":
		return copyFile(objectPath, localDest)
	case "s3":
		return s3Download(st, objectPath, localDest, t.Config["region"], t.Config["access_key"], t.Config["secret_key"])
	case "webdav":
		req, err := http.NewRequest("GET", objectPath, nil)
		if err != nil {
			return err
		}
		if t.Config["username"] != "" {
			req.SetBasicAuth(t.Config["username"], t.Config["password"])
		}
		resp, err := proxyhttp.Client(st, 5*time.Minute).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return fmt.Errorf("webdav GET HTTP %d", resp.StatusCode)
		}
		out, err := os.OpenFile(localDest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, cerr := io.Copy(out, resp.Body)
		if err := out.Close(); err != nil && cerr == nil {
			cerr = err
		}
		return cerr
	case "sftp":
		rpath, rerr := sftpRemotePath(objectPath)
		if rerr != nil {
			return rerr
		}
		return sftpDownloadV3(st, t.Config, rpath, localDest)
	default:
		return fmt.Errorf("unsupported storage type: %s", t.Type)
	}
}

// DeleteObject removes a backup object from its backing storage target.
func DeleteObject(st *store.Store, storageID, objectPath string) error {
	if objectPath == "" {
		return nil
	}
	t, err := loadTarget(st, storageID)
	if err != nil {
		if os.IsNotExist(err) || storageID == "" {
			_ = os.Remove(objectPath)
			return nil
		}
		return err
	}
	switch t.Type {
	case "local":
		err := os.Remove(objectPath)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	case "s3":
		return s3SignAndDo(st, "DELETE", objectPath, "", t.Config["region"], t.Config["access_key"], t.Config["secret_key"])
	case "webdav":
		req, err := http.NewRequest("DELETE", objectPath, nil)
		if err != nil {
			return err
		}
		if t.Config["username"] != "" {
			req.SetBasicAuth(t.Config["username"], t.Config["password"])
		}
		resp, err := proxyhttp.Client(st, 30*time.Second).Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 && resp.StatusCode != 404 {
			return fmt.Errorf("webdav DELETE HTTP %d", resp.StatusCode)
		}
		return nil
	case "sftp":
		rpath, rerr := sftpRemotePath(objectPath)
		if rerr != nil {
			return rerr
		}
		return sftpDeleteV3(st, t.Config, rpath)
	default:
		return fmt.Errorf("unsupported storage type: %s", t.Type)
	}
}

func sftpRemotePath(objectPath string) (string, error) {
	if strings.HasPrefix(objectPath, "sftp://") {
		u, err := url.Parse(objectPath)
		if err == nil && u.Path != "" {
			return u.Path, nil
		}
	}
	if strings.HasPrefix(objectPath, "/") {
		return objectPath, nil
	}
	return "", errors.New("invalid sftp object path")
}

func s3Download(st *store.Store, rawURL, localDest, region, accessKey, secretKey string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if region == "" {
		region = "auto"
	}
	payloadHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return err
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
	canonReq := strings.Join([]string{"GET", canonicalURI, canonQuery, canonHdrs.String(), signedHdrs, payloadHash}, "\n")
	canonHash := sha256HexBytes([]byte(canonReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	strToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, canonHash)
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := fmt.Sprintf("%x", hmacSHA256(kSigning, strToSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", accessKey, scope, signedHdrs, sig))

	resp, err := proxyhttp.Client(st, 10*time.Minute).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("s3 GET HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(localDest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, resp.Body)
	if err := out.Close(); err != nil && cerr == nil {
		cerr = err
	}
	return cerr
}
