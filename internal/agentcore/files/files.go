package files

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"panel/internal/store"
	"panel/internal/vault"
)

type Entry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Hidden  bool   `json:"hidden"`
	Perm    string `json:"perm"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"`
}

type SearchMatch struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Line    int    `json:"line,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

type Manager struct {
	st       *store.Store
	trashDir string
}

func NewManager(st *store.Store) *Manager {
	td := filepath.Join(st.DataDir, ".panel_trash")
	_ = os.MkdirAll(td, 0o700)
	return &Manager{st: st, trashDir: td}
}

func cleanAbs(p string) string {
	if p == "" {
		return "/"
	}
	return filepath.Clean(p)
}

func (m *Manager) List(dirPath string, showHidden bool) ([]Entry, error) {
	dirPath = cleanAbs(dirPath)
	items, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}
	var res []Entry
	for _, it := range items {
		nm := it.Name()
		hidden := strings.HasPrefix(nm, ".")
		if !showHidden && hidden {
			continue
		}
		info, err := it.Info()
		if err != nil {
			continue
		}
		res = append(res, Entry{
			Name:    nm,
			Path:    filepath.Join(dirPath, nm),
			IsDir:   it.IsDir(),
			Hidden:  hidden,
			Perm:    fmt.Sprintf("%04o", info.Mode().Perm()),
			Size:    info.Size(),
			ModTime: info.ModTime().Unix(),
		})
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].IsDir != res[j].IsDir {
			return res[i].IsDir
		}
		return strings.ToLower(res[i].Name) < strings.ToLower(res[j].Name)
	})
	return res, nil
}

func (m *Manager) ReadText(filePath string) (string, error) {
	content, _, _, err := m.ReadTextRange(filePath, 0, 0)
	return content, err
}

func (m *Manager) ReadTextRange(filePath string, offset int64, tailLines int) (string, int64, bool, error) {
	filePath = cleanAbs(filePath)
	info, err := os.Stat(filePath)
	if err != nil {
		return "", 0, false, err
	}
	if info.IsDir() {
		return "", 0, false, errors.New("cannot read directory")
	}
	if tailLines > 0 {
		f, err := os.Open(filePath)
		if err != nil {
			return "", info.Size(), false, err
		}
		defer f.Close()
		const maxTailRead = 2 * 1024 * 1024
		start := info.Size() - maxTailRead
		if start < 0 {
			start = 0
		}
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return "", info.Size(), false, err
		}
		b, err := io.ReadAll(f)
		if err != nil {
			return "", info.Size(), false, err
		}
		lines := strings.Split(string(b), "\n")
		if len(lines) > tailLines {
			lines = lines[len(lines)-tailLines:]
		}
		return strings.Join(lines, "\n"), info.Size(), start > 0, nil
	}
	if offset > 0 || info.Size() > 4*1024*1024 {
		if offset <= 0 && info.Size() > 4*1024*1024 {
			return "", info.Size(), true, errors.New("file exceeds 4 MiB inline editor limit")
		}
		f, err := os.Open(filePath)
		if err != nil {
			return "", info.Size(), false, err
		}
		defer f.Close()
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return "", info.Size(), false, err
		}
		const maxChunk = 4 * 1024 * 1024
		b, err := io.ReadAll(io.LimitReader(f, maxChunk))
		if err != nil {
			return "", info.Size(), false, err
		}
		return string(b), info.Size(), offset+int64(len(b)) < info.Size(), nil
	}
	b, err := os.ReadFile(filePath)
	if err != nil {
		return "", info.Size(), false, err
	}
	return string(b), info.Size(), false, nil
}

func (m *Manager) WriteText(filePath, content, username string) error {
	filePath = cleanAbs(filePath)
	mode := os.FileMode(0o644)
	if info, err := os.Stat(filePath); err == nil {
		mode = info.Mode().Perm()
		if info.Size() <= 2*1024*1024 {
			if old, err := os.ReadFile(filePath); err == nil {
				m.saveSnapshot(filePath, string(old), username)
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filePath, []byte(content), mode)
}

func (m *Manager) saveSnapshot(targetPath, content, user string) {
	_, _ = m.st.DB.Exec(`INSERT INTO config_snapshots(id, node_id, target_path, content, created_by, created_at) VALUES (?, 'local', ?, ?, ?, ?)`,
		"snp_"+vault.RandomHex(8), targetPath, content, user, time.Now().Unix())
	_, _ = m.st.DB.Exec(`DELETE FROM config_snapshots WHERE node_id='local' AND target_path=? AND id NOT IN (
		SELECT id FROM config_snapshots WHERE node_id='local' AND target_path=? ORDER BY created_at DESC LIMIT 5
	)`, targetPath, targetPath)
}

func (m *Manager) Mkdir(path string, isFile bool) error {
	path = cleanAbs(path)
	if isFile {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		return f.Close()
	}
	return os.MkdirAll(path, 0o755)
}

func (m *Manager) Rename(oldPath, newPath string) error {
	return os.Rename(cleanAbs(oldPath), cleanAbs(newPath))
}

func (m *Manager) Copy(src, dst string) error {
	src = cleanAbs(src)
	dst = cleanAbs(dst)
	if src == dst {
		return errors.New("source and destination are identical")
	}
	if strings.HasPrefix(dst, src+string(filepath.Separator)) {
		return errors.New("cannot copy directory into itself")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return copyAny(src, dst)
}

func (m *Manager) MoveBatch(paths []string, destDir string) error {
	destDir = cleanAbs(destDir)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	for _, p := range paths {
		src := cleanAbs(p)
		if src == "/" || src == "" {
			return errors.New("refusing to move root path")
		}
		dst := filepath.Join(destDir, filepath.Base(src))
		if src == dst {
			continue
		}
		if strings.HasPrefix(dst, src+string(filepath.Separator)) {
			return errors.New("cannot move directory into itself")
		}
		if err := os.Rename(src, dst); err != nil {
			if cerr := copyAny(src, dst); cerr != nil {
				return cerr
			}
			_ = os.RemoveAll(src)
		}
	}
	return nil
}

func (m *Manager) Chmod(path, octal string, recursive bool) error {
	path = cleanAbs(path)
	modeVal, err := strconv.ParseUint(octal, 8, 32)
	if err != nil {
		return errors.New("invalid octal mode")
	}
	mode := os.FileMode(modeVal)
	if !recursive {
		return os.Chmod(path, mode)
	}
	return filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		return os.Chmod(p, mode)
	})
}

func (m *Manager) Chown(path, owner, group string, recursive bool) error {
	if runtime.GOOS == "windows" {
		return errors.New("chown is not supported on Windows")
	}
	path = cleanAbs(path)
	uid := -1
	gid := -1
	if strings.TrimSpace(owner) != "" {
		if v, err := strconv.Atoi(strings.TrimSpace(owner)); err == nil {
			uid = v
		} else if u, err := user.Lookup(strings.TrimSpace(owner)); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
		} else {
			return fmt.Errorf("unknown user: %s", owner)
		}
	}
	if strings.TrimSpace(group) != "" {
		if v, err := strconv.Atoi(strings.TrimSpace(group)); err == nil {
			gid = v
		} else if g, err := user.LookupGroup(strings.TrimSpace(group)); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		} else {
			return fmt.Errorf("unknown group: %s", group)
		}
	}
	if uid < 0 && gid < 0 {
		return errors.New("owner or group is required")
	}
	if !recursive {
		return os.Lchown(path, uid, gid)
	}
	return filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	})
}

func (m *Manager) Delete(paths []string, permanent bool, deletedBy string) error {
	for _, p := range paths {
		p = cleanAbs(p)
		if p == "/" || p == "" {
			return errors.New("refusing to delete root path")
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if permanent {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
			continue
		}
		tok := fmt.Sprintf("%d_%s_%s", time.Now().UnixNano(), vault.RandomHex(4), filepath.Base(p))
		dst := filepath.Join(m.trashDir, tok)
		if err := os.Rename(p, dst); err != nil {
			// Cross-device fallback: copy + remove
			if cerr := copyAny(p, dst); cerr != nil {
				return cerr
			}
			_ = os.RemoveAll(p)
		}
		isDir := 0
		if info.IsDir() {
			isDir = 1
		}
		_, _ = m.st.DB.Exec(`INSERT INTO file_trash(id, node_id, original_path, trash_token, is_dir, size_bytes, deleted_by, deleted_at)
			VALUES (?, 'local', ?, ?, ?, ?, ?, ?)`,
			"tr_"+vault.RandomHex(8), p, tok, isDir, info.Size(), deletedBy, time.Now().Unix())
	}
	return nil
}

type TrashItem struct {
	ID           string `json:"id"`
	OriginalPath string `json:"original_path"`
	Name         string `json:"name"`
	IsDir        bool   `json:"is_dir"`
	SizeBytes    int64  `json:"size_bytes"`
	DeletedBy    string `json:"deleted_by"`
	DeletedAt    int64  `json:"deleted_at"`
}

func (m *Manager) ListTrash() ([]TrashItem, error) {
	rows, err := m.st.DB.Query(`SELECT id, original_path, is_dir, size_bytes, deleted_by, deleted_at FROM file_trash WHERE node_id='local' ORDER BY deleted_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrashItem
	for rows.Next() {
		var it TrashItem
		var isDir int
		if rows.Scan(&it.ID, &it.OriginalPath, &isDir, &it.SizeBytes, &it.DeletedBy, &it.DeletedAt) == nil {
			it.IsDir = isDir == 1
			it.Name = filepath.Base(it.OriginalPath)
			out = append(out, it)
		}
	}
	return out, nil
}

func (m *Manager) RestoreTrash(id string) error {
	return m.RestoreTrashWithOpt(id, false)
}

func (m *Manager) RestoreTrashWithOpt(id string, overwrite bool) error {
	var orig, tok string
	if err := m.st.DB.QueryRow(`SELECT original_path, trash_token FROM file_trash WHERE id=? AND node_id='local'`, id).Scan(&orig, &tok); err != nil {
		return err
	}
	if !overwrite {
		if _, err := os.Lstat(orig); err == nil {
			return fmt.Errorf("destination already exists: %s", orig)
		}
	} else {
		_ = os.RemoveAll(orig)
	}
	src := filepath.Join(m.trashDir, tok)
	_ = os.MkdirAll(filepath.Dir(orig), 0o755)
	if err := os.Rename(src, orig); err != nil {
		if cerr := copyAny(src, orig); cerr != nil {
			return cerr
		}
		_ = os.RemoveAll(src)
	}
	_, _ = m.st.DB.Exec(`DELETE FROM file_trash WHERE id=?`, id)
	return nil
}

func (m *Manager) DeleteTrashItem(id string) error {
	var tok string
	if err := m.st.DB.QueryRow(`SELECT trash_token FROM file_trash WHERE id=? AND node_id='local'`, id).Scan(&tok); err != nil {
		return err
	}
	_ = os.RemoveAll(filepath.Join(m.trashDir, tok))
	_, err := m.st.DB.Exec(`DELETE FROM file_trash WHERE id=? AND node_id='local'`, id)
	return err
}

func (m *Manager) EmptyTrash() error {
	rows, err := m.st.DB.Query(`SELECT trash_token FROM file_trash WHERE node_id='local'`)
	if err == nil {
		var toks []string
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				toks = append(toks, t)
			}
		}
		_ = rows.Close()
		for _, t := range toks {
			_ = os.RemoveAll(filepath.Join(m.trashDir, t))
		}
	}
	_, err = m.st.DB.Exec(`DELETE FROM file_trash WHERE node_id='local'`)
	return err
}

func (m *Manager) Checksum(filePath string) (string, error) {
	f, err := os.Open(cleanAbs(filePath))
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Manager) Search(root, query string) ([]SearchMatch, error) {
	return m.SearchWithMode(root, query, "both")
}

func (m *Manager) SearchWithMode(root, query, mode string) ([]SearchMatch, error) {
	root = cleanAbs(root)
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return []SearchMatch{}, nil
	}
	if mode == "" {
		mode = "both"
	}
	var out []SearchMatch
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if len(out) >= 100 {
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch path {
			case "/proc", "/sys", "/dev", "/run":
				return filepath.SkipDir
			}
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
		}
		if mode != "content" && strings.Contains(strings.ToLower(d.Name()), q) {
			out = append(out, SearchMatch{Path: path, Name: d.Name()})
		}
		if mode != "name" && !d.IsDir() && len(out) < 100 {
			info, ierr := d.Info()
			if ierr == nil && info.Size() <= 512*1024 {
				if b, rerr := os.ReadFile(path); rerr == nil {
					lines := strings.Split(string(b), "\n")
					for idx, ln := range lines {
						if strings.Contains(strings.ToLower(ln), q) {
							snip := strings.TrimSpace(ln)
							if len(snip) > 120 {
								snip = snip[:120]
							}
							out = append(out, SearchMatch{Path: path, Name: d.Name(), Line: idx + 1, Snippet: snip})
							break
						}
					}
				}
			}
		}
		return nil
	})
	return out, nil
}

func (m *Manager) Compress(paths []string, dstArchive string) error {
	dstArchive = cleanAbs(dstArchive)
	if strings.HasSuffix(dstArchive, ".zip") {
		f, err := os.Create(dstArchive)
		if err != nil {
			return err
		}
		zw := zip.NewWriter(f)
		var walkErr error
		for _, p := range paths {
			p = cleanAbs(p)
			base := filepath.Dir(p)
			walkErr = filepath.WalkDir(p, func(cur string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
					return nil
				}
				rel, err := filepath.Rel(base, cur)
				if err != nil {
					return err
				}
				w, werr := zw.Create(filepath.ToSlash(rel))
				if werr != nil {
					return werr
				}
				rf, rerr := os.Open(cur)
				if rerr != nil {
					return rerr
				}
				_, cerr := io.Copy(w, rf)
				_ = rf.Close()
				return cerr
			})
			if walkErr != nil {
				_ = zw.Close()
				_ = f.Close()
				return walkErr
			}
		}
		if err := zw.Close(); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}

	f, err := os.Create(dstArchive)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, p := range paths {
		p = cleanAbs(p)
		base := filepath.Dir(p)
		walkErr := filepath.WalkDir(p, func(cur string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, lerr := os.Lstat(cur)
			if lerr != nil {
				return lerr
			}
			linkTarget := ""
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, _ = os.Readlink(cur)
			}
			rel, rerr := filepath.Rel(base, cur)
			if rerr != nil {
				return rerr
			}
			hdr, herr := tar.FileInfoHeader(info, linkTarget)
			if herr != nil {
				return herr
			}
			hdr.Name = filepath.ToSlash(rel)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rf, oerr := os.Open(cur)
			if oerr != nil {
				return oerr
			}
			_, cerr := io.Copy(tw, rf)
			_ = rf.Close()
			return cerr
		})
		if walkErr != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return walkErr
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = f.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func isWithinDir(base, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (m *Manager) Extract(archivePath, dstDir string) error {
	archivePath = cleanAbs(archivePath)
	dstDir = cleanAbs(dstDir)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	const maxExtractBytes = 2 * 1024 * 1024 * 1024
	var totalWritten int64
	if strings.HasSuffix(archivePath, ".zip") {
		r, err := zip.OpenReader(archivePath)
		if err != nil {
			return err
		}
		defer r.Close()
		for _, f := range r.File {
			target := filepath.Join(dstDir, f.Name)
			if !isWithinDir(dstDir, target) {
				continue
			}
			if f.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if f.FileInfo().IsDir() {
				if err := os.MkdirAll(target, 0o755); err != nil {
					return err
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			out, err := os.Create(target)
			if err != nil {
				_ = rc.Close()
				return err
			}
			n, cerr := io.Copy(out, io.LimitReader(rc, maxExtractBytes-totalWritten+1))
			_ = rc.Close()
			if cerr != nil {
				_ = out.Close()
				return cerr
			}
			totalWritten += n
			if totalWritten > maxExtractBytes {
				_ = out.Close()
				return errors.New("extracted size exceeds 2 GiB safety limit")
			}
			if err := out.Close(); err != nil {
				return err
			}
		}
		return nil
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, hdr.Name)
		if !isWithinDir(dstDir, target) {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		n, cerr := io.Copy(out, io.LimitReader(tr, maxExtractBytes-totalWritten+1))
		if cerr != nil {
			_ = out.Close()
			return cerr
		}
		totalWritten += n
		if totalWritten > maxExtractBytes {
			_ = out.Close()
			return errors.New("extracted size exceeds 2 GiB safety limit")
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
}

func copyAny(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		_ = os.RemoveAll(dst)
		return os.Symlink(target, dst)
	}
	if !info.IsDir() {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode())
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	}
	if err := os.MkdirAll(dst, info.Mode()); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := copyAny(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}
