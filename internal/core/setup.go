package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/sys"
)

// IsInteractiveTerminal reports whether both stdin and stdout are attached to character devices (TTYs).
func IsInteractiveTerminal(stdin io.Reader, stdout io.Writer) bool {
	inFile, okIn := stdin.(*os.File)
	outFile, okOut := stdout.(*os.File)
	if !okIn || !okOut {
		return false
	}
	inInfo, err := inFile.Stat()
	if err != nil || inInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	outInfo, err := outFile.Stat()
	if err != nil || outInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	return true
}

// SetupDeps injects side-effecting operations for testing RunSetup without touching live services.
type SetupDeps struct {
	IsInteractive  func(stdin io.Reader, stdout io.Writer) bool
	RunMenu        func(args []string, stdin io.Reader, stdout, stderr io.Writer) error
	Apply          func(cfgPath, outDir string, runner sys.Runner) error
	Status         func(cfgPath, outDir string, runner sys.Runner) (*StatusReport, error)
	ImportCert     func(cfgPath, outDir, certFile, keyFile string) (cert.Status, error)
	SelfSignedCert func(cfgPath, outDir string, extraHosts []string, now time.Time) (cert.Status, error)
	RenewCert      func(ctx context.Context, opts RenewCertOptions) (RenewCertResult, error)
	// BeforeWrite is an optional test hook invoked right after user confirmation and before
	// atomic no-clobber config creation to exercise concurrent file/symlink creation races.
	BeforeWrite func(cfgPath string)
	Runner      sys.Runner
}

func (d SetupDeps) withDefaults() SetupDeps {
	if d.IsInteractive == nil {
		d.IsInteractive = IsInteractiveTerminal
	}
	if d.RunMenu == nil {
		d.RunMenu = RunMenu
	}
	if d.Apply == nil {
		d.Apply = Apply
	}
	if d.Status == nil {
		d.Status = Status
	}
	if d.ImportCert == nil {
		d.ImportCert = ImportServerCert
	}
	if d.SelfSignedCert == nil {
		d.SelfSignedCert = GenerateServerSelfSignedCert
	}
	if d.RenewCert == nil {
		d.RenewCert = RenewServerCert
	}
	return d
}

// RunSetup runs the guided Chinese first-install wizard for Server (full), or opens the
// interactive management menu without overwriting if the target config already exists.
func RunSetup(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFS("setup", stderr)
	role := fs.String("role", config.RoleServer, "setup role: server or client")
	cfgPath := fs.String("config", DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch *role {
	case config.RoleServer:
		return runSetupWithDeps(*cfgPath, *outDir, stdin, stdout, stderr, SetupDeps{})
	case config.RoleClient:
		return runClientSetup(*cfgPath, *outDir, stdin, stdout, stderr)
	default:
		return fmt.Errorf("无效的安装角色 %q（可选 server 或 client）", *role)
	}
}

func runSetupWithDeps(cfgPath, outDir string, stdin io.Reader, stdout, stderr io.Writer, deps SetupDeps) error {
	deps = deps.withDefaults()
	cfgPath = strings.TrimSpace(cfgPath)
	if cfgPath == "" {
		cfgPath = DefaultConfigPath
	}
	outDir = normalizeOutDir(outDir)

	reader := bufio.NewReader(stdin)
	// Use Lstat so even a dangling symlink is detected and never overwritten.
	if _, err := os.Lstat(cfgPath); err == nil {
		if _, statErr := os.Stat(cfgPath); statErr != nil {
			return fmt.Errorf("目标配置路径 %s 已存在但不可读取（可能为悬空符号链接），拒绝覆盖: %w", cfgPath, statErr)
		}
		existing, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		if existing.Role != config.RoleServer {
			return fmt.Errorf("已有 %s 配置，请用 --config 指定独立的 Server 配置路径", existing.Role)
		}
		reinstall, err := promptExistingConfigChoice(reader, stdout, cfgPath)
		if err != nil {
			return err
		}
		if !reinstall {
			fmt.Fprintf(stdout, "保留现有配置并进入管理菜单。\n")
			return deps.RunMenu([]string{"--config", cfgPath, "--out", outDir}, reader, stdout, stderr)
		}
		return runServerWizard(cfgPath, outDir, true, true, reader, stdin, stdout, stderr, deps)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查配置文件 %s 失败: %w", cfgPath, err)
	}

	return runServerWizard(cfgPath, outDir, false, true, reader, stdin, stdout, stderr, deps)
}

func runServerWizard(cfgPath, outDir string, reinstall, enterMenu bool, reader *bufio.Reader, stdin io.Reader, stdout, stderr io.Writer, deps SetupDeps) error {
	deps = deps.withDefaults()
	if reinstall {
		fmt.Fprintln(stdout, "=== trew Server (full) 重新运行安装向导 ===")
		fmt.Fprintf(stdout, "说明：仅在最后一步确认后才会将原配置备份至 %s.bak 并写入新配置；按 Ctrl+C 或直接结束输入可随时取消。\n", cfgPath)
	} else {
		fmt.Fprintln(stdout, "=== trew Server (full) 中文首装向导 ===")
		fmt.Fprintln(stdout, "说明：仅在最后一步确认后才会写入配置与启动服务；按 Ctrl+C 或直接结束输入可随时取消。")
	}
	fmt.Fprintln(stdout)

	domain, parsedPort, ok, err := promptDomainOrPort(reader, stdout)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
		return nil
	}

	defaultListen := 443
	if parsedPort > 0 {
		defaultListen = parsedPort
	}
	listenPort := parsedPort
	if listenPort == 0 {
		listenPort, ok, err = promptPort(reader, stdout, "请输入服务器实际监听端口", defaultListen)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
			return nil
		}
	}

	publicPort, ok, err := promptPort(reader, stdout, "请输入公网访问端口（NAT 映射端口，非 NAT 直接回车）", listenPort)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
		return nil
	}

	certMode, acmeEmail, pemCertFile, pemKeyFile, ok, err := promptCertChoice(reader, stdout)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
		return nil
	}

	// Print non-sensitive summary and require explicit confirmation before writing anything.
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "--- 配置摘要 ---")
	fmt.Fprintf(stdout, "  角色预设:   server (full)\n")
	fmt.Fprintf(stdout, "  域名:       %s\n", domain)
	fmt.Fprintf(stdout, "  实际监听端口: %d\n", listenPort)
	if publicPort != listenPort {
		fmt.Fprintf(stdout, "  公网端口:   %d (NAT 模式)\n", publicPort)
	} else {
		fmt.Fprintf(stdout, "  公网端口:   %d\n", publicPort)
	}
	fmt.Fprintf(stdout, "  证书方式:   %s\n", certModeLabel(certMode))
	if certMode == config.CertHTTP01 && acmeEmail != "" {
		fmt.Fprintf(stdout, "  ACME 邮箱:  %s\n", acmeEmail)
	}
	if certMode == config.CertPEM {
		fmt.Fprintf(stdout, "  证书文件:   %s\n", pemCertFile)
		fmt.Fprintf(stdout, "  私钥文件:   %s\n", pemKeyFile)
	}
	fmt.Fprintf(stdout, "  配置文件:   %s\n", cfgPath)
	if reinstall {
		fmt.Fprintf(stdout, "  原配置备份: %s.bak\n", cfgPath)
	}
	fmt.Fprintf(stdout, "  运行目录:   %s\n", outDir)
	fmt.Fprintln(stdout)

	confirmPrompt := "确认写入配置、准备证书并启动服务？[y/N]: "
	if reinstall {
		confirmPrompt = "确认备份原配置、写入新配置、准备证书并启动服务？[y/N]: "
	}
	confirmed, err := promptConfirm(reader, stdout, confirmPrompt)
	if err != nil {
		return err
	}
	if !confirmed {
		fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
		return nil
	}

	cfg := config.DefaultServerConfig(config.PresetFull)
	cfg.Server.Domain = domain
	cfg.Server.ListenPort = listenPort
	cfg.Server.PublicPort = publicPort
	cfg.Server.NATMode = publicPort != listenPort
	cfg.Server.Cert.Mode = certMode
	if certMode == config.CertHTTP01 {
		cfg.Server.Cert.ACMEEmail = acmeEmail
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}

	if deps.BeforeWrite != nil {
		deps.BeforeWrite(cfgPath)
	}
	if reinstall {
		if err := backupAndReplaceConfig(cfgPath, cfg); err != nil {
			return fmt.Errorf("备份并写入配置文件 %s 失败: %w", cfgPath, err)
		}
		fmt.Fprintf(stdout, "[1/3] 已备份原配置至 %s.bak 并写入新配置 %s\n", cfgPath, cfgPath)
	} else {
		// Atomic O_CREATE|O_EXCL write guarantees an existing file or dangling symlink created
		// between initial check and confirmation is never clobbered.
		if err := saveConfigNoClobber(cfgPath, cfg); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("配置文件 %s 在确认期间已存在（含符号链接），为防止覆盖已中止写入；请检查该文件或运行 trew menu", cfgPath)
			}
			return fmt.Errorf("写入配置文件 %s 失败: %w", cfgPath, err)
		}
		fmt.Fprintf(stdout, "[1/3] 已写入配置文件 %s\n", cfgPath)
	}

	cfgFlags := fmt.Sprintf("--config %s --out %s", cfgPath, outDir)
	// Prepare certificate according to selected mode.
	switch certMode {
	case config.CertSelfSigned:
		if _, err := deps.SelfSignedCert(cfgPath, outDir, nil, time.Now().UTC()); err != nil {
			return fmt.Errorf("生成自签证书失败（配置已保存在 %s；排查后可运行 trew server cert self-signed %s && trew apply %s，再运行 trew menu）: %w", cfgPath, cfgFlags, cfgFlags, err)
		}
		fmt.Fprintf(stdout, "[2/3] 已生成并安装自签证书到 %s\n", filepath.Join(outDir, "certs"))
	case config.CertPEM:
		if _, err := deps.ImportCert(cfgPath, outDir, pemCertFile, pemKeyFile); err != nil {
			return fmt.Errorf("导入 PEM 证书失败（配置已保存在 %s；修正证书路径后可运行 trew server cert import --cert <CERT> --key <KEY> %s && trew apply %s，再运行 trew menu）: %w", cfgPath, cfgFlags, cfgFlags, err)
		}
		fmt.Fprintf(stdout, "[2/3] 已导入并安装 PEM 证书到 %s\n", filepath.Join(outDir, "certs"))
	case config.CertHTTP01:
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		_, err := deps.RenewCert(ctx, RenewCertOptions{
			ConfigPath:       cfgPath,
			OutDir:           outDir,
			Force:            true,
			HTTP01ListenAddr: ":80",
			NoReload:         true,
			Runner:           deps.Runner,
		})
		if err != nil {
			return fmt.Errorf("ACME HTTP-01 证书签发失败（配置已保存在 %s；请确认域名已解析且 80 端口可达后，重新运行 trew server cert renew --yes %s && trew apply %s，完成后再运行 trew menu）: %w", cfgPath, cfgFlags, cfgFlags, err)
		}
		fmt.Fprintf(stdout, "[2/3] 已通过 ACME HTTP-01 签发并安装证书到 %s\n", filepath.Join(outDir, "certs"))
	}

	if err := deps.Apply(cfgPath, outDir, deps.Runner); err != nil {
		return fmt.Errorf("应用配置并启动服务失败（配置已保存在 %s；可用 trew status %s 排查后重跑 trew apply %s，完成后再运行 trew menu）: %w", cfgPath, cfgFlags, cfgFlags, err)
	}
	fmt.Fprintln(stdout, "[3/3] 服务已应用并启动。")

	if st, err := deps.Status(cfgPath, outDir, deps.Runner); err == nil && st != nil {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "--- 服务状态 ---")
		svcs := make([]string, 0, len(st.Services))
		for name := range st.Services {
			svcs = append(svcs, name)
		}
		sort.Strings(svcs)
		for _, name := range svcs {
			fmt.Fprintf(stdout, "  %-16s %s\n", name, st.Services[name])
		}
	}

	exportCmd := "trew server node export"
	if cfgPath != DefaultConfigPath {
		exportCmd = fmt.Sprintf("trew server node export --config %s", cfgPath)
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "安装完成！后续常用操作：")
	fmt.Fprintln(stdout, "  - 进入管理菜单：运行 trew（交互终端）或 trew menu")
	fmt.Fprintf(stdout, "  - 导出分享链接（含节点凭证，默认不在此回显）：%s\n", exportCmd)
	fmt.Fprintln(stdout, "  - CDN 首选：客户端使用 XHTTP packet-up，CDN 支持 ECH 时可一并启用。")
	fmt.Fprintln(stdout, "    如需指定 CDN 拨号 IP，用 trew node relay-link --via <IP:端口>，保留原域名。")
	fmt.Fprintln(stdout, "    REALITY 可用于低延迟直连。")

	// In an interactive terminal, automatically enter the management menu after setup succeeds,
	// passing the buffered reader so any pre-buffered input bytes are preserved.
	if enterMenu && deps.IsInteractive(stdin, stdout) {
		fmt.Fprintln(stdout)
		return deps.RunMenu([]string{"--config", cfgPath, "--out", outDir}, reader, stdout, stderr)
	}
	return nil
}

func promptExistingConfigChoice(r *bufio.Reader, w io.Writer, cfgPath string) (bool, error) {
	fmt.Fprintf(w, "检测到已有配置文件 %s：\n", cfgPath)
	fmt.Fprintln(w, "  1. 保留现有配置并进入管理菜单（默认，回车）")
	fmt.Fprintf(w, "  2. 重新运行安装向导（原配置备份至 %s.bak）\n", cfgPath)
	for {
		fmt.Fprint(w, "请选择 [1]: ")
		val, ok, err := readLine(r)
		if err != nil {
			return false, err
		}
		if !ok || val == "" || val == "1" {
			return false, nil
		}
		if val == "2" {
			return true, nil
		}
		fmt.Fprintln(w, "无效选项，请输入 1 或 2（回车默认 1）。")
	}
}

func backupAndReplaceConfig(cfgPath string, cfg *config.Config) error {
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		return err
	}
	if raw, err := os.ReadFile(cfgPath); err == nil {
		bakPath := cfgPath + ".bak"
		tmp, err := os.CreateTemp(filepath.Dir(bakPath), ".config-bak-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		cleanup := func() { _ = os.Remove(tmpName) }
		if _, err := tmp.Write(raw); err != nil {
			_ = tmp.Close()
			cleanup()
			return err
		}
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			cleanup()
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			cleanup()
			return err
		}
		if err := tmp.Close(); err != nil {
			cleanup()
			return err
		}
		if err := os.Rename(tmpName, bakPath); err != nil {
			cleanup()
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return config.Save(cfgPath, cfg)
}

func saveConfigNoClobber(cfgPath string, cfg *config.Config) error {
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.OpenFile(cfgPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(cfgPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(cfgPath)
		return err
	}
	return f.Close()
}

func readLine(r *bufio.Reader) (string, bool, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			if strings.TrimSpace(line) == "" {
				return "", false, nil
			}
			return strings.TrimSpace(line), true, nil
		}
		return "", false, err
	}
	return strings.TrimSpace(line), true, nil
}

func promptDomain(r *bufio.Reader, w io.Writer) (string, bool, error) {
	for {
		fmt.Fprint(w, "请输入服务器域名（例如 example.com）: ")
		val, ok, err := readLine(r)
		if err != nil || !ok {
			return "", false, err
		}
		if isValidSetupDomain(val) {
			return strings.ToLower(strings.TrimSpace(val)), true, nil
		}
		fmt.Fprintln(w, "域名格式无效，请输入合法 ASCII 域名（每段 1-63 位字母/数字/连字符，首尾不能为连字符）。")
	}
}

func parseDomainAndPort(raw string) (domain string, port int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, false
	}
	if strings.Contains(s, ":") {
		idx := strings.LastIndex(s, ":")
		d := strings.ToLower(strings.TrimSpace(s[:idx]))
		pStr := strings.TrimSpace(s[idx+1:])
		if !isValidSetupDomain(d) {
			return "", 0, false
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		return d, p, true
	}
	if !isValidSetupDomain(s) {
		return "", 0, false
	}
	return strings.ToLower(s), 0, true
}

func promptDomainOrPort(r *bufio.Reader, w io.Writer) (string, int, bool, error) {
	for {
		fmt.Fprint(w, "请输入服务器域名或 域名:端口（例如 example.com 或 example.com:8443）: ")
		val, ok, err := readLine(r)
		if err != nil || !ok {
			return "", 0, false, err
		}
		if d, p, valid := parseDomainAndPort(val); valid {
			return d, p, true, nil
		}
		fmt.Fprintln(w, "域名或端口格式无效，请输入合法 ASCII 域名或 域名:1-65535。")
	}
}

// isValidSetupDomain enforces strict ASCII DNS label syntax (RFC 1035/1123) to prevent
// Nginx template metacharacters or malformed hostnames from entering server config.
func isValidSetupDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	if len(d) < 3 || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return false
			}
		}
	}
	// Reject all-numeric TLD (e.g. IPv4 literals).
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

func promptPort(r *bufio.Reader, w io.Writer, label string, def int) (int, bool, error) {
	for {
		fmt.Fprintf(w, "%s [默认 %d]: ", label, def)
		val, ok, err := readLine(r)
		if err != nil || !ok {
			return 0, false, err
		}
		if val == "" {
			return def, true, nil
		}
		p, perr := strconv.Atoi(val)
		if perr == nil && p >= 1 && p <= 65535 {
			return p, true, nil
		}
		fmt.Fprintln(w, "端口无效，请输入 1 到 65535 之间的整数。")
	}
}

func promptCertChoice(r *bufio.Reader, w io.Writer) (mode, email, certFile, keyFile string, ok bool, err error) {
	for {
		fmt.Fprintln(w, "请选择 TLS 证书方式：")
		fmt.Fprintln(w, "  1) ACME HTTP-01 自动签发（推荐，需域名已解析且 80 端口可达）")
		fmt.Fprintln(w, "  2) 导入已有 PEM 证书与私钥")
		fmt.Fprintln(w, "  3) 生成自签证书（仅限测试或内网场景）")
		fmt.Fprint(w, "请输入选项 [1/2/3，默认 1]: ")
		choice, got, rerr := readLine(r)
		if rerr != nil || !got {
			return "", "", "", "", false, rerr
		}
		if choice == "" {
			choice = "1"
		}
		switch choice {
		case "1":
			for {
				fmt.Fprint(w, "请输入 ACME 联系邮箱（可选，直接回车跳过）: ")
				em, gotEm, eerr := readLine(r)
				if eerr != nil || !gotEm {
					return "", "", "", "", false, eerr
				}
				if em == "" || (strings.Contains(em, "@") && !strings.ContainsAny(em, " \t")) {
					return config.CertHTTP01, em, "", "", true, nil
				}
				fmt.Fprintln(w, "邮箱格式无效，请重新输入或直接回车跳过。")
			}
		case "2":
			cf, gotC, cerr := promptReadableFile(r, w, "请输入 PEM 证书文件路径: ")
			if cerr != nil || !gotC {
				return "", "", "", "", false, cerr
			}
			kf, gotK, kerr := promptReadableFile(r, w, "请输入 PEM 私钥文件路径: ")
			if kerr != nil || !gotK {
				return "", "", "", "", false, kerr
			}
			return config.CertPEM, "", cf, kf, true, nil
		case "3":
			return config.CertSelfSigned, "", "", "", true, nil
		default:
			fmt.Fprintln(w, "无效选项，请输入 1、2 或 3。")
		}
	}
}

func promptReadableFile(r *bufio.Reader, w io.Writer, label string) (string, bool, error) {
	for {
		fmt.Fprint(w, label)
		p, ok, err := readLine(r)
		if err != nil || !ok {
			return "", false, err
		}
		if p == "" {
			fmt.Fprintln(w, "文件路径不能为空。")
			continue
		}
		info, serr := os.Stat(p)
		if serr != nil || info.IsDir() {
			fmt.Fprintf(w, "无法读取文件 %s，请确认路径正确。\n", p)
			continue
		}
		return p, true, nil
	}
}

func promptConfirm(r *bufio.Reader, w io.Writer, label string) (bool, error) {
	fmt.Fprint(w, label)
	val, ok, err := readLine(r)
	if err != nil || !ok {
		return false, err
	}
	v := strings.ToLower(strings.TrimSpace(val))
	return v == "y" || v == "yes", nil
}

func promptConfirmDefaultYes(r *bufio.Reader, w io.Writer, label string) (bool, error) {
	fmt.Fprint(w, label)
	val, ok, err := readLine(r)
	if err != nil || !ok {
		return false, err
	}
	v := strings.ToLower(strings.TrimSpace(val))
	return v == "" || v == "y" || v == "yes", nil
}

func certModeLabel(mode string) string {
	switch mode {
	case config.CertHTTP01:
		return "ACME HTTP-01 自动签发"
	case config.CertPEM:
		return "导入已有 PEM 证书"
	case config.CertSelfSigned:
		return "自签证书"
	default:
		return mode
	}
}
