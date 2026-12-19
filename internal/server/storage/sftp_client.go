package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	sshmgr "panel/internal/agentcore/ssh"
	"panel/internal/store"
)

const (
	sshFXPInit   = 1
	sshFXPVer    = 2
	sshFXPOpen   = 3
	sshFXPClose  = 4
	sshFXPRead   = 5
	sshFXPWrite  = 6
	sshFXPRemove = 13
	sshFXPMkdir  = 14
	sshFXPStatus = 101
	sshFXPHandle = 102
	sshFXPData   = 103

	sshFXFOk    = 0
	sshFXFEOF   = 1
	sshFXFRead  = 0x00000001
	sshFXFWrite = 0x00000002
	sshFXFCreat = 0x00000008
	sshFXFTrunc = 0x00000010
)

type sftpConn struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	reqID  uint32
}

func dialSFTP(st *store.Store, cfg map[string]string) (*sftpConn, error) {
	port := strings.TrimSpace(cfg["port"])
	if port == "" {
		port = "22"
	}
	user := strings.TrimSpace(cfg["username"])
	if user == "" {
		user = "root"
	}
	host := strings.TrimSpace(cfg["host"])
	if host == "" {
		return nil, errors.New("sftp host is required")
	}

	var methods []ssh.AuthMethod
	if priv := strings.TrimSpace(cfg["private_key"]); priv != "" {
		var signer ssh.Signer
		var err error
		if pp := cfg["passphrase"]; pp != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(priv), []byte(pp))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(priv))
		}
		if err != nil {
			return nil, fmt.Errorf("parse sftp private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if pw := cfg["password"]; pw != "" {
		methods = append(methods, ssh.Password(pw))
	}
	if len(methods) == 0 {
		return nil, errors.New("sftp password or private_key is required")
	}

	cc := &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: sshmgr.NewTOFUHostKeyCallback(st),
		Timeout:         15 * time.Second,
	}
	addr := net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), port)
	client, err := ssh.Dial("tcp", addr, cc)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("request sftp subsystem: %w", err)
	}

	sc := &sftpConn{client: client, sess: sess, stdin: stdin, stdout: stdout}
	if err := sc.init(); err != nil {
		sc.close()
		return nil, err
	}
	return sc, nil
}

func (c *sftpConn) close() {
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.sess != nil {
		_ = c.sess.Close()
	}
	if c.client != nil {
		_ = c.client.Close()
	}
}

func (c *sftpConn) nextID() uint32 {
	c.reqID++
	return c.reqID
}

func (c *sftpConn) writePacket(pkt []byte) error {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(pkt)))
	if _, err := c.stdin.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := c.stdin.Write(pkt)
	return err
}

func (c *sftpConn) readPacket() (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c.stdout, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	sz := binary.BigEndian.Uint32(lenBuf[:])
	if sz == 0 || sz > 16<<20 {
		return 0, nil, fmt.Errorf("invalid sftp packet size: %d", sz)
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(c.stdout, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func appendSFTPString(dst []byte, s string) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(s)))
	dst = append(dst, b[:]...)
	return append(dst, s...)
}

func readSFTPString(buf []byte) (string, []byte, bool) {
	if len(buf) < 4 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint32(buf[:4]))
	buf = buf[4:]
	if n < 0 || n > len(buf) {
		return "", nil, false
	}
	return string(buf[:n]), buf[n:], true
}

func parseSFTPStatus(payload []byte) (uint32, uint32, string) {
	if len(payload) < 8 {
		return 0, 4, "malformed sftp status"
	}
	id := binary.BigEndian.Uint32(payload[:4])
	code := binary.BigEndian.Uint32(payload[4:8])
	msg, _, _ := readSFTPString(payload[8:])
	return id, code, msg
}

func (c *sftpConn) init() error {
	var pkt [5]byte
	pkt[0] = sshFXPInit
	binary.BigEndian.PutUint32(pkt[1:5], 3) // SFTP v3
	if err := c.writePacket(pkt[:]); err != nil {
		return err
	}
	tp, _, err := c.readPacket()
	if err != nil {
		return err
	}
	if tp != sshFXPVer {
		return fmt.Errorf("unexpected sftp init response type %d", tp)
	}
	return nil
}

func (c *sftpConn) mkdirAll(dir string) error {
	dir = path.Clean(dir)
	if dir == "" || dir == "." || dir == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	cur := ""
	if strings.HasPrefix(dir, "/") {
		cur = "/"
	}
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "/" || cur == "" {
			cur += part
		} else {
			cur += "/" + part
		}
		id := c.nextID()
		var pkt []byte
		pkt = append(pkt, sshFXPMkdir)
		var ib [4]byte
		binary.BigEndian.PutUint32(ib[:], id)
		pkt = append(pkt, ib[:]...)
		pkt = appendSFTPString(pkt, cur)
		var attr [4]byte // empty attrs flags = 0
		pkt = append(pkt, attr[:]...)
		if err := c.writePacket(pkt); err != nil {
			return err
		}
		tp, pay, err := c.readPacket()
		if err != nil {
			return err
		}
		if tp == sshFXPStatus {
			_, code, _ := parseSFTPStatus(pay)
			// Directory may already exist (status 4 failure or 11); ignore existing dir errors on intermediate steps
			_ = code
		}
	}
	return nil
}

func (c *sftpConn) openFile(remotePath string, flags uint32) (string, error) {
	id := c.nextID()
	var pkt []byte
	pkt = append(pkt, sshFXPOpen)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], id)
	pkt = append(pkt, b4[:]...)
	pkt = appendSFTPString(pkt, remotePath)
	binary.BigEndian.PutUint32(b4[:], flags)
	pkt = append(pkt, b4[:]...)
	pkt = append(pkt, 0, 0, 0, 0) // attrs flags = 0
	if err := c.writePacket(pkt); err != nil {
		return "", err
	}
	tp, pay, err := c.readPacket()
	if err != nil {
		return "", err
	}
	if tp == sshFXPStatus {
		_, code, msg := parseSFTPStatus(pay)
		return "", fmt.Errorf("sftp open %s failed (code=%d): %s", remotePath, code, msg)
	}
	if tp != sshFXPHandle || len(pay) < 4 {
		return "", fmt.Errorf("unexpected sftp open response %d", tp)
	}
	handle, _, ok := readSFTPString(pay[4:])
	if !ok {
		return "", errors.New("malformed sftp handle")
	}
	return handle, nil
}

func (c *sftpConn) closeHandle(handle string) {
	id := c.nextID()
	var pkt []byte
	pkt = append(pkt, sshFXPClose)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], id)
	pkt = append(pkt, b4[:]...)
	pkt = appendSFTPString(pkt, handle)
	if err := c.writePacket(pkt); err == nil {
		_, _, _ = c.readPacket()
	}
}

func (c *sftpConn) removeFile(remotePath string) error {
	id := c.nextID()
	var pkt []byte
	pkt = append(pkt, sshFXPRemove)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], id)
	pkt = append(pkt, b4[:]...)
	pkt = appendSFTPString(pkt, remotePath)
	if err := c.writePacket(pkt); err != nil {
		return err
	}
	tp, pay, err := c.readPacket()
	if err != nil {
		return err
	}
	if tp == sshFXPStatus {
		_, code, msg := parseSFTPStatus(pay)
		if code != sshFXFOk {
			return fmt.Errorf("sftp remove %s failed (code=%d): %s", remotePath, code, msg)
		}
	}
	return nil
}

func sftpUploadV3(st *store.Store, cfg map[string]string, localFile, remotePath string) error {
	sc, err := dialSFTP(st, cfg)
	if err != nil {
		return err
	}
	defer sc.close()

	if err := sc.mkdirAll(path.Dir(remotePath)); err != nil {
		return err
	}
	handle, err := sc.openFile(remotePath, sshFXFWrite|sshFXFCreat|sshFXFTrunc)
	if err != nil {
		return err
	}
	defer sc.closeHandle(handle)

	f, err := os.Open(localFile)
	if err != nil {
		return err
	}
	defer f.Close()

	buf := make([]byte, 32*1024)
	var offset uint64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			id := sc.nextID()
			var pkt []byte
			pkt = append(pkt, sshFXPWrite)
			var b4 [4]byte
			var b8 [8]byte
			binary.BigEndian.PutUint32(b4[:], id)
			pkt = append(pkt, b4[:]...)
			pkt = appendSFTPString(pkt, handle)
			binary.BigEndian.PutUint64(b8[:], offset)
			pkt = append(pkt, b8[:]...)
			binary.BigEndian.PutUint32(b4[:], uint32(n))
			pkt = append(pkt, b4[:]...)
			pkt = append(pkt, buf[:n]...)
			if err := sc.writePacket(pkt); err != nil {
				return err
			}
			tp, pay, err := sc.readPacket()
			if err != nil {
				return err
			}
			if tp == sshFXPStatus {
				_, code, msg := parseSFTPStatus(pay)
				if code != sshFXFOk {
					return fmt.Errorf("sftp write failed (code=%d): %s", code, msg)
				}
			}
			offset += uint64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}

func sftpDownloadV3(st *store.Store, cfg map[string]string, remotePath, localDest string) error {
	sc, err := dialSFTP(st, cfg)
	if err != nil {
		return err
	}
	defer sc.close()

	handle, err := sc.openFile(remotePath, sshFXFRead)
	if err != nil {
		return err
	}
	defer sc.closeHandle(handle)

	out, err := os.OpenFile(localDest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	var offset uint64
	const chunkSz = 32 * 1024
	for {
		id := sc.nextID()
		var pkt []byte
		pkt = append(pkt, sshFXPRead)
		var b4 [4]byte
		var b8 [8]byte
		binary.BigEndian.PutUint32(b4[:], id)
		pkt = append(pkt, b4[:]...)
		pkt = appendSFTPString(pkt, handle)
		binary.BigEndian.PutUint64(b8[:], offset)
		pkt = append(pkt, b8[:]...)
		binary.BigEndian.PutUint32(b4[:], chunkSz)
		pkt = append(pkt, b4[:]...)
		if err := sc.writePacket(pkt); err != nil {
			return err
		}
		tp, pay, err := sc.readPacket()
		if err != nil {
			return err
		}
		if tp == sshFXPStatus {
			_, code, msg := parseSFTPStatus(pay)
			if code == sshFXFEOF {
				break
			}
			return fmt.Errorf("sftp read failed (code=%d): %s", code, msg)
		}
		if tp != sshFXPData || len(pay) < 4 {
			return fmt.Errorf("unexpected sftp read response %d", tp)
		}
		data, _, ok := readSFTPString(pay[4:])
		if !ok {
			return errors.New("malformed sftp data packet")
		}
		if len(data) == 0 {
			break
		}
		if _, werr := out.Write([]byte(data)); werr != nil {
			return werr
		}
		offset += uint64(len(data))
	}
	return nil
}

func sftpDeleteV3(st *store.Store, cfg map[string]string, remotePath string) error {
	sc, err := dialSFTP(st, cfg)
	if err != nil {
		return err
	}
	defer sc.close()
	return sc.removeFile(remotePath)
}
