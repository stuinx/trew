// Package sys handles host preflight checks, service unit rendering, atomic Server activation, and rollback.
package sys

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	InitSystemd = "systemd"
	InitOpenRC  = "openrc"
	InitUnknown = "unknown"
)

// Runner abstracts OS command execution and read-only host probes for deterministic unit testing.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	LookPath(file string) (string, error)
	ReadFile(path string) ([]byte, error)
	Stat(path string) (os.FileInfo, error)
}

// ExecRunner is the default production Runner backed by os/exec and os.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (ExecRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (ExecRunner) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (ExecRunner) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

// Report describes host OS, init system, container environment, and Nginx capabilities.
type Report struct {
	OS               string `json:"os"`
	Version          string `json:"version"`
	Kernel           string `json:"kernel"`
	Arch             string `json:"arch"`
	InitSystem       string `json:"init_system"`
	IsLXC            bool   `json:"is_lxc"`
	NginxLegacyHTTP2 bool   `json:"nginx_legacy_http2,omitempty"`
	NginxHTTP3       bool   `json:"nginx_http3"`
	StreamModulePath string `json:"stream_module_path,omitempty"`
}

var commonStreamModulePaths = []string{
	"/usr/lib/nginx/modules/ngx_stream_module.so",
	"/usr/lib64/nginx/modules/ngx_stream_module.so",
	"/etc/nginx/modules/ngx_stream_module.so",
	"/usr/share/nginx/modules/ngx_stream_module.so",
}

// Preflight inspects the local host using ExecRunner.
func Preflight() (Report, error) {
	return PreflightWithRunner(ExecRunner{})
}

// PreflightWithRunner inspects the host environment using the provided Runner.
func PreflightWithRunner(r Runner) (Report, error) {
	if r == nil {
		r = ExecRunner{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep := Report{
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		InitSystem: InitUnknown,
	}

	if data, err := r.ReadFile("/etc/os-release"); err == nil {
		id, ver := parseOSRelease(string(data))
		if id != "" {
			rep.OS = id
		}
		if ver != "" {
			rep.Version = ver
		}
	}

	if out, err := r.Run(ctx, "uname", "-r"); err == nil {
		rep.Kernel = strings.TrimSpace(out)
	}

	// Detect init system: systemd vs openrc.
	if _, err := r.Stat("/run/systemd/system"); err == nil {
		rep.InitSystem = InitSystemd
	} else if _, err := r.Stat("/run/openrc"); err == nil {
		rep.InitSystem = InitOpenRC
	} else if _, err := r.LookPath("systemctl"); err == nil {
		rep.InitSystem = InitSystemd
	} else if _, err := r.LookPath("rc-service"); err == nil {
		rep.InitSystem = InitOpenRC
	}

	// Detect LXC container.
	if envData, err := r.ReadFile("/proc/1/environ"); err == nil {
		if strings.Contains(string(envData), "container=lxc") {
			rep.IsLXC = true
		}
	}
	if !rep.IsLXC {
		if cgData, err := r.ReadFile("/proc/1/cgroup"); err == nil {
			if strings.Contains(strings.ToLower(string(cgData)), "lxc") {
				rep.IsLXC = true
			}
		}
	}
	if !rep.IsLXC {
		if out, err := r.Run(ctx, "systemd-detect-virt"); err == nil {
			if strings.EqualFold(strings.TrimSpace(out), "lxc") {
				rep.IsLXC = true
			}
		}
	}

	// Detect Nginx HTTP/3 support via `nginx -V`.
	if out, err := r.Run(ctx, "nginx", "-V"); err == nil || strings.Contains(out, "configure arguments:") {
		if _, version, ok := strings.Cut(out, "nginx version: nginx/"); ok && len(strings.Fields(version)) > 0 {
			major, minor, found := strings.Cut(strings.Fields(version)[0], ".")
			minor, _, _ = strings.Cut(minor, ".")
			majorNum, majorErr := strconv.Atoi(major)
			minorNum, minorErr := strconv.Atoi(minor)
			rep.NginxLegacyHTTP2 = found && majorErr == nil && minorErr == nil && majorNum == 1 && minorNum < 25
		}
		if strings.Contains(out, "http_v3_module") {
			rep.NginxHTTP3 = true
		}
	}

	// Probe common paths for ngx_stream_module.so.
	for _, p := range commonStreamModulePaths {
		if _, err := r.Stat(p); err == nil {
			rep.StreamModulePath = p
			break
		}
	}

	return rep, nil
}

func parseOSRelease(content string) (id, version string) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}
