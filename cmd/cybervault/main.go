package main

import (
	"context"
	"flag"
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
	"syscall"
	"time"

	"github.com/venuspcs/cybervault/internal/server"
	"github.com/venuspcs/cybervault/internal/version"
)

const restartEnv = "CYBERVAULT_RESTARTING"

func main() {
	port := flag.Int("port", 8765, "Local HTTP UI port (bound strictly to 127.0.0.1)")
	configDir := flag.String("config-dir", "", "Config directory (default: user config dir/cybervault)")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open browser window on startup")
	noElevate := flag.Bool("no-elevate", false, "Skip privilege elevation check (for headless/automated runs)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s v%s (%s, Free Edition)\n", version.AppName, version.Version(), version.Target())
		return
	}

	elevated := checkElevated()
	if !elevated && !*noElevate && os.Getenv("CYBERVAULT_NO_ELEVATE") != "1" {
		log.Printf("[%s] Notice: running without elevated admin privileges. Launch via launch-cybervault.sh (Linux pkexec/sudo) or CyberVault.exe UAC manifest (Windows) for full-drive access.", version.AppName)
	}

	cfg := *configDir
	if cfg == "" {
		base, err := os.UserConfigDir()
		if err != nil || base == "" {
			base = "."
		}
		cfg = filepath.Join(base, "cybervault")
	}

	srv, err := server.New(cfg, elevated)
	if err != nil {
		log.Fatalf("Failed to initialize %s: %v", version.AppName, err)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	restarting := os.Getenv(restartEnv) == "1"
	ln, err := listenWithRetry(addr, restarting)
	if err != nil {
		log.Fatalf("Failed to bind %s: %v", addr, err)
	}
	actualURL := fmt.Sprintf("http://%s", ln.Addr().String())

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("%s v%s (%s) listening on %s (elevated=%v, Free Edition, pid=%d)",
		version.AppName, version.Version(), version.Target(), actualURL, elevated, os.Getpid())

	// A restart never opens a second browser tab: the existing tab reloads itself.
	if !*noBrowser && !restarting {
		go func() {
			time.Sleep(300 * time.Millisecond)
			openBrowser(actualURL)
		}()
	}

	stopCh := make(chan string, 2)
	var stopOnce sync.Once
	requestStop := func(reason string) {
		stopOnce.Do(func() { stopCh <- reason })
	}

	srv.SetLifecycle(server.Lifecycle{
		Restart:  func() { time.Sleep(200 * time.Millisecond); requestStop("restart") },
		Shutdown: func() { time.Sleep(200 * time.Millisecond); requestStop("shutdown") },
	})

	// Graceful shutdown on SIGINT/SIGTERM: cleanly unmounts virtual drives & drops elevated session
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	serveDone := make(chan struct{})
	go func() {
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("Server error: %v", err)
		}
		close(serveDone)
	}()

	reason := "shutdown"
	select {
	case <-sigCh:
	case reason = <-stopCh:
	case <-serveDone:
	}

	log.Printf("[%s] %s: shutting down cleanly — unmounting virtual drives and clearing keys...", version.AppName, reason)
	srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = httpSrv.Shutdown(ctx)
	cancel()
	_ = ln.Close()

	if reason != "restart" {
		log.Printf("[%s] Stopped.", version.AppName)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		log.Printf("[%s] Restart failed: %v", version.AppName, err)
		os.Exit(1)
	}
	args := restartArgs(os.Args[1:])
	cmd := exec.Command(exe, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = nil
	cmd.Env = append(withoutEnv(os.Environ(), restartEnv), restartEnv+"=1")
	log.Printf("[%s] Restarting on %s ...", version.AppName, addr)
	if err := cmd.Start(); err != nil {
		log.Printf("[%s] Restart failed to start: %v", version.AppName, err)
		os.Exit(1)
	}
	// Stay alive as the parent so the menu launcher (which waits on this
	// process and records the port) keeps tracking CyberVault across restarts.
	go func() {
		for s := range sigCh {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}

// restartArgs keeps the original flags, forces --no-browser, and pins the port
// that is actually in use so the restarted copy binds the exact same port.
func restartArgs(orig []string) []string {
	out := []string{}
	for _, a := range orig {
		if a == "--no-browser" || a == "-no-browser" || a == "--no-browser=true" || a == "-no-browser=true" {
			continue
		}
		out = append(out, a)
	}
	return append(out, "--no-browser")
}

func withoutEnv(env []string, key string) []string {
	out := env[:0:0]
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// listenWithRetry binds the UI port. After a restart the previous process may
// still be releasing the socket, so retry briefly instead of failing.
func listenWithRetry(addr string, retry bool) (net.Listener, error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !retry || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func checkElevated() bool {
	if runtime.GOOS == "windows" {
		// On Windows, opening \.PHYSICALDRIVE0 or running net session succeeds only when elevated
		cmd := exec.Command("net", "session")
		return cmd.Run() == nil
	}
	return os.Geteuid() == 0
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}
