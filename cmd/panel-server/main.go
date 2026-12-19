package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"panel/internal/provider"
	"panel/internal/server/api"
	"panel/internal/store"
	"panel/internal/vault"
	"panel/internal/version"
)

func defaultDataDir() string {
	if d := strings.TrimSpace(os.Getenv("PANEL_DATA_DIR")); d != "" {
		return d
	}
	if runtime.GOOS == "linux" {
		if os.Geteuid() == 0 {
			return "/opt/panel/data"
		}
	}
	return filepath.Join(".", "data")
}

func main() {
	dataDir := defaultDataDir()
	v, err := vault.LoadOrInit(dataDir)
	if err != nil {
		log.Fatalf("vault init: %v", err)
	}
	st, err := store.Open(dataDir, v)
	if err != nil {
		log.Fatalf("store init: %v", err)
	}
	defer st.Close()

	// Handle emergency CLI subcommands (/usr/local/bin/panel ...)
	if len(os.Args) > 1 {
		runRescueCLI(st, os.Args[1:])
		return
	}

	prov := provider.New(dataDir)
	srv := api.NewServer(st, prov)

	webPort := st.GetSetting("web_port")
	if webPort == "" {
		webPort = "18888"
	}
	apiPort := st.GetSetting("api_port")
	if apiPort == "" {
		apiPort = "19999"
	}
	if envWeb := strings.TrimSpace(os.Getenv("PANEL_WEB_PORT")); envWeb != "" {
		webPort = envWeb
	}
	if envAPI := strings.TrimSpace(os.Getenv("PANEL_API_PORT")); envAPI != "" {
		apiPort = envAPI
	}

	isLocalDev := runtime.GOOS != "linux" || os.Getenv("PANEL_ALLOW_HTTP") == "1" || os.Getenv("PANEL_DEV") == "1"
	useHTTPS := !isLocalDev || st.GetSetting("panel_https") == "true"

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var tlsCfg *tls.Config
	var tlsSelfSigned bool
	var tlsFingerprint string
	if useHTTPS {
		if certID := strings.TrimSpace(st.GetSetting("panel_https_cert_id")); certID != "" {
			if cerr := api.SyncPanelCertFromDB(st, certID); cerr != nil {
				log.Printf("[PANEL] failed to sync configured HTTPS certificate (%s): %v", certID, cerr)
			}
		}
		var localPubIP string
		_ = st.DB.QueryRow(`SELECT public_ip FROM nodes WHERE is_local=1 LIMIT 1`).Scan(&localPubIP)
		var extraIPs []string
		if ip := strings.TrimSpace(localPubIP); ip != "" && ip != "127.0.0.1" {
			extraIPs = append(extraIPs, ip)
		}
		selfKP, _, certPath, _, cerr := vault.EnsureSelfSignedCert(dataDir, extraIPs, nil)
		if cerr != nil {
			log.Fatalf("[PANEL] failed to initialize TLS certificate: %v", cerr)
		}
		var tlsReady atomic.Bool
		hrc := vault.NewHotReloadCert(
			filepath.Join(dataDir, "panel-acme.crt"),
			filepath.Join(dataDir, "panel-acme.key"),
			selfKP,
			func(fp string, selfSigned bool) {
				srv.SetTLSInfo(true, selfSigned, fp)
				log.Printf("[PANEL] TLS certificate active (self_signed=%v, sha256=%s)", selfSigned, fp)
				if tlsReady.Load() {
					srv.NotifyTLSReplaced(fp, selfSigned)
				}
			},
		)
		_, initFP, initSelf := hrc.Active()
		tlsReady.Store(true)
		tlsSelfSigned = initSelf
		tlsFingerprint = initFP
		tlsCfg = &tls.Config{GetCertificate: hrc.GetCertificate, MinVersion: tls.VersionTLS12}
		srv.SetTLSInfo(true, tlsSelfSigned, tlsFingerprint)
		srv.SetTLSReloader(func() (string, bool) {
			_, fp, self := hrc.ForceReload()
			return fp, self
		})
		srv.SetTLSStatusFunc(hrc.Status)
		go func() {
			t := time.NewTicker(60 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-sigCtx.Done():
					return
				case <-t.C:
					hrc.Active()
				}
			}
		}()
		if tlsSelfSigned {
			log.Printf("[PANEL] TLS self-signed certificate ready: %s (sha256=%s)", certPath, tlsFingerprint)
		} else {
			log.Printf("[PANEL] TLS certificate hot-reload active from %s (sha256=%s)", filepath.Join(dataDir, "panel-acme.crt"), tlsFingerprint)
		}
	}

	entSuffix := ""
	if ent := strings.Trim(strings.TrimSpace(st.GetSetting("entrance_code")), "/"); ent != "" {
		entSuffix = "/" + ent
	}

	// Start Control / Agent Hub on :19999
	apiAddr := ":" + apiPort
	apiLn, err := net.Listen("tcp", apiAddr)
	if err != nil {
		log.Fatalf("api listen %s: %v", apiAddr, err)
	}
	var apiHandler http.Handler
	if isLocalDev {
		apiHandler = srv.Router(false)
	} else {
		apiHandler = srv.AgentRouter()
	}
	if useHTTPS && tlsCfg != nil {
		apiLn = tls.NewListener(apiLn, tlsCfg)
	}
	apiSrv := &http.Server{Addr: apiAddr, Handler: apiHandler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}

	// Start Web UI + Same-origin API/WS on :18888
	webAddr := ":" + webPort
	webLn, err := net.Listen("tcp", webAddr)
	if err != nil {
		log.Fatalf("web listen %s: %v", webAddr, err)
	}
	if useHTTPS && tlsCfg != nil {
		webLn = vault.NewTLSOrRedirectListener(webLn, tlsCfg)
	}
	webSrv := &http.Server{Addr: webAddr, Handler: srv.Router(true), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}

	errCh := make(chan error, 2)
	go func() {
		if useHTTPS {
			log.Printf("[PANEL] Agent Hub (TLS) listening on %s", apiAddr)
		} else {
			log.Printf("[PANEL] Backend API & Agent Hub (dev HTTP) listening on %s", apiAddr)
		}
		if err := apiSrv.Serve(apiLn); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("api serve %s: %w", apiAddr, err)
		}
	}()
	go func() {
		if useHTTPS {
			log.Printf("[PANEL] Web UI + API (HTTPS) listening on https://0.0.0.0:%s%s (data=%s, self_signed=%v)", webPort, entSuffix, dataDir, tlsSelfSigned)
		} else {
			log.Printf("[PANEL] Web UI + API (dev HTTP) listening on http://0.0.0.0:%s%s (data=%s)", webPort, entSuffix, dataDir)
		}
		if err := webSrv.Serve(webLn); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("web serve %s: %w", webAddr, err)
		}
	}()

	select {
	case <-sigCtx.Done():
		log.Printf("[PANEL] shutdown signal received, draining connections...")
	case serr := <-errCh:
		srv.Close()
		log.Fatalf("%v", serr)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var shutWG sync.WaitGroup
	shutWG.Add(2)
	go func() {
		defer shutWG.Done()
		_ = webSrv.Shutdown(shutCtx)
	}()
	go func() {
		defer shutWG.Done()
		_ = apiSrv.Shutdown(shutCtx)
	}()
	shutWG.Wait()
	srv.Close()
}

func runRescueCLI(st *store.Store, args []string) {
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "version":
		fmt.Printf("panel %s (%s/%s) built %s\n", version.Version, runtime.GOOS, runtime.GOARCH, version.BuildTime)
	case "info":
		fmt.Printf("Panel Version  : %s (%s)\n", version.Version, version.BuildTime)
		fmt.Printf("Panel DataDir  : %s\n", st.DataDir)
		fmt.Printf("Web Port       : %s\n", st.GetSetting("web_port"))
		fmt.Printf("API/Agent Port : %s\n", st.GetSetting("api_port"))
		if ent := strings.Trim(strings.TrimSpace(st.GetSetting("entrance_code")), "/"); ent != "" {
			fmt.Printf("Entrance       : /%s (or /entrance/%s)\n", ent, ent)
		} else {
			fmt.Printf("Entrance       : (disabled)\n")
		}
		fmt.Printf("Network Region : %s\n", st.GetSetting("network_region"))
		fmt.Printf("IP Whitelist   : %s\n", st.GetSetting("ip_whitelist"))
		var banCnt int
		_ = st.DB.QueryRow(`SELECT COUNT(1) FROM ip_blacklist WHERE banned_until > ?`, time.Now().Unix()).Scan(&banCnt)
		fmt.Printf("IP Blacklist   : %d active (24h)\n", banCnt)
	case "update":
		var uURL, uRepo, uFile string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "-h", "--help":
				fmt.Println("Usage: panel update [--url <binary_or_gz_url>] [--repo <owner/repo>] [--file <local_path>]")
				return
			case "--url":
				if i+1 < len(rest) {
					uURL = rest[i+1]
					i++
				}
			case "--repo":
				if i+1 < len(rest) {
					uRepo = rest[i+1]
					i++
				}
			case "--file":
				if i+1 < len(rest) {
					uFile = rest[i+1]
					i++
				}
			}
		}
		if uURL == "" {
			uURL = strings.TrimSpace(st.GetSetting("update_url"))
		}
		if uRepo == "" {
			uRepo = strings.TrimSpace(st.GetSetting("update_repo"))
			if uRepo == "" {
				uRepo = version.DefaultRepo
			}
		}
		if runtime.GOOS != "linux" {
			fmt.Printf("[PANEL] (win-mock) update target: repo=%s url=%s file=%s\n", uRepo, uURL, uFile)
			return
		}
		_ = st.Close()
		var scriptArgs []string
		if uFile != "" {
			scriptArgs = append(scriptArgs, "--file", uFile)
		} else if uURL != "" {
			scriptArgs = append(scriptArgs, "--url", uURL)
		} else {
			scriptArgs = append(scriptArgs, "--repo", uRepo)
		}
		var c *exec.Cmd
		if _, err := os.Stat("/opt/panel/update.sh"); err == nil {
			c = exec.Command("bash", append([]string{"/opt/panel/update.sh"}, scriptArgs...)...)
		} else {
			q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			quoted := make([]string, len(scriptArgs))
			for i, a := range scriptArgs {
				quoted[i] = q(a)
			}
			rawURL := fmt.Sprintf("https://raw.githubusercontent.com/%s/main/scripts/update.sh", uRepo)
			rawCmd := fmt.Sprintf("curl -fsSL %s | bash -s -- %s", q(rawURL), strings.Join(quoted, " "))
			c = exec.Command("bash", "-c", rawCmd)
		}
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		if err := c.Run(); err != nil {
			log.Fatalf("update failed: %v", err)
		}
	case "uninstall":
		yes := false
		keepData := false
		for _, a := range rest {
			switch a {
			case "-h", "--help":
				fmt.Println("Usage: panel uninstall [--yes|-y] [--keep-data]")
				return
			case "-y", "--yes":
				yes = true
			case "--keep-data":
				keepData = true
			}
		}
		if !yes {
			fmt.Print("[PANEL] This stops and removes Panel services & /opt/panel (Docker containers & websites remain untouched).\nType 'yes' to confirm uninstall: ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				fmt.Println("[PANEL] Cancelled.")
				return
			}
		}
		if runtime.GOOS != "linux" {
			fmt.Printf("[PANEL] (win-mock) uninstalled (keep_data=%v)\n", keepData)
			return
		}
		_ = st.Close()
		uArgs := []string{"/opt/panel/uninstall.sh", "--yes"}
		if keepData {
			uArgs = append(uArgs, "--keep-data")
		}
		if _, err := os.Stat("/opt/panel/uninstall.sh"); err == nil {
			c := exec.Command("bash", uArgs...)
			c.Stdout = os.Stdout
			c.Stderr = os.Stderr
			if err := c.Run(); err != nil {
				log.Fatalf("uninstall failed: %v", err)
			}
			return
		}
		inline := `systemctl disable --now panel-server panel-agent panel-iperf3 panel-acme-renew.timer panel-acme-renew.service 2>/dev/null || true
rm -f /etc/systemd/system/panel-server.service /etc/systemd/system/panel-agent.service /etc/systemd/system/panel-iperf3.service /etc/systemd/system/panel-acme-renew.timer /etc/systemd/system/panel-acme-renew.service
systemctl daemon-reload 2>/dev/null || true
nft delete table inet panel_fw 2>/dev/null || true
rm -f /etc/nftables.d/panel_fw.nft /usr/local/bin/panel
`
		if keepData {
			inline += `rm -f /opt/panel/panel-server /opt/panel/panel-server.bak /opt/panel/panel-agent /opt/panel/*.sh`
		} else {
			inline += `rm -rf /opt/panel`
		}
		c := exec.Command("bash", "-c", inline)
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		if err := c.Run(); err != nil {
			log.Fatalf("uninstall failed: %v", err)
		}
	case "reset-password":
		newPass := ""
		if len(args) > 1 {
			newPass = args[1]
		} else {
			newPass = vault.RandomHex(6)
		}
		_, err := st.DB.Exec(`UPDATE users SET password_hash=?, failed_attempts=0, locked_until=0, updated_at=? WHERE username='admin'`,
			store.HashPassword(newPass), time.Now().Unix())
		if err != nil {
			log.Fatalf("reset-password failed: %v", err)
		}
		_, _ = st.DB.Exec(`DELETE FROM ip_blacklist`)
		_, _ = st.DB.Exec(`DELETE FROM sessions`)
		fmt.Printf("[PANEL] admin password reset to: %s\n", newPass)
	case "reset-2fa":
		_, _ = st.DB.Exec(`UPDATE users SET totp_enabled=0, totp_secret_enc='' WHERE username='admin'`)
		fmt.Println("[PANEL] 2FA (TOTP) disabled for admin")
	case "reset-whitelist":
		_ = st.SetSetting("ip_whitelist", "[]", false)
		fmt.Println("[PANEL] IP whitelist cleared")
	case "reset-blacklist", "unban":
		if len(rest) > 0 && strings.TrimSpace(rest[0]) != "" {
			ip := strings.TrimSpace(rest[0])
			_, _ = st.DB.Exec(`DELETE FROM ip_blacklist WHERE ip=?`, ip)
			fmt.Printf("[PANEL] IP %s removed from blacklist\n", ip)
		} else {
			_, _ = st.DB.Exec(`DELETE FROM ip_blacklist`)
			_, _ = st.DB.Exec(`UPDATE users SET failed_attempts=0, locked_until=0`)
			fmt.Println("[PANEL] All IP blacklist entries cleared")
		}
	case "reset-entrance":
		if len(rest) > 0 && strings.Trim(strings.TrimSpace(rest[0]), "/") != "" {
			code := strings.Trim(strings.TrimSpace(rest[0]), "/")
			_ = st.SetSetting("entrance_code", code, false)
			fmt.Printf("[PANEL] Secret entrance set to: /%s\n", code)
		} else {
			_ = st.SetSetting("entrance_code", "", false)
			fmt.Println("[PANEL] Secret entrance cleared")
		}
	case "reset-https":
		_ = st.SetSetting("panel_https_cert_id", "", false)
		_ = st.SetSetting("panel_https", "false", false)
		_ = os.Remove(filepath.Join(st.DataDir, "panel-tls.crt"))
		_ = os.Remove(filepath.Join(st.DataDir, "panel-tls.key"))
		_ = os.Remove(filepath.Join(st.DataDir, "panel-acme.crt"))
		_ = os.Remove(filepath.Join(st.DataDir, "panel-acme.key"))
		fmt.Println("[PANEL] Custom HTTPS certificate cleared and self-signed TLS files reset (production Linux always enforces HTTPS; restart panel-server to regenerate)")
	default:
		fmt.Println("Usage: panel [info | version | update | uninstall | reset-password [newpass] | reset-2fa | reset-whitelist | reset-blacklist [ip] | reset-entrance [code] | reset-https]")
	}
}
