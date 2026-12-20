// The ZeroTier backend spawns an isolated termoak-zt-worker child process
// (linked statically against libzt 1.8.10) per ZeroTier network.
//
// termoak-netd itself stays pure Go (CGO_ENABLED=0). ZeroTier is registered
// automatically whenever a termoak-zt-worker executable is present (next to
// termoak-netd, in PATH, or configured via TERMOAK_NETD_ZT_WORKER / -zt-worker).
// Without it, zerotier networks answer unsupported_kind and hello omits it.

package main

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/TermoakSSH/server/netd/internal/netd"
	"github.com/TermoakSSH/server/netd/internal/zt"
)

var ztBackend = &zt.Backend{}

func findZerotierWorker() string {
	if envPath := os.Getenv("TERMOAK_NETD_ZT_WORKER"); envPath != "" {
		if envPath == "none" {
			return ""
		}
		if isExecutable(envPath) {
			return envPath
		}
		return ""
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{"termoak-zt-worker", filepath.Base(exe) + "-zt-worker"} {
			cand := filepath.Join(dir, name)
			if isExecutable(cand) {
				return cand
			}
		}
		// Staging naming: /usr/local/bin/termoak-netd-next -> termoak-zt-worker-next
		if base := filepath.Base(exe); len(base) > len("termoak-netd") && base[:len("termoak-netd")] == "termoak-netd" {
			suffix := base[len("termoak-netd"):]
			cand := filepath.Join(dir, "termoak-zt-worker"+suffix)
			if isExecutable(cand) {
				return cand
			}
		}
	}
	if p, err := exec.LookPath("termoak-zt-worker"); err == nil {
		return p
	}
	return ""
}

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func init() {
	if worker := findZerotierWorker(); worker != "" {
		ztBackend.WorkerPath = worker
		netd.Register("zerotier", ztBackend)
	}
	backendSetup = append(backendSetup, func(o backendOptions, log *slog.Logger) {
		ztBackend.StateDir = o.StateDir
		ztBackend.RootsPath = o.ZerotierRoots
		if o.ZerotierWorker != "" {
			if o.ZerotierWorker == "none" {
				netd.Unregister("zerotier")
				ztBackend.WorkerPath = ""
				return
			}
			if isExecutable(o.ZerotierWorker) {
				ztBackend.WorkerPath = o.ZerotierWorker
				netd.Register("zerotier", ztBackend)
			} else {
				log.Warn("configured -zt-worker is not executable; ZeroTier disabled", "path", o.ZerotierWorker)
				netd.Unregister("zerotier")
			}
		}
	})
}
