package core

import (
	"bufio"
	"context"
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
	RunMenu        func(args []string, stdin io.Reader, stdout, stderr io.Writer) error
	Apply          func(cfgPath, outDir string, runner sys.Runner) error
	Status         func(cfgPath, outDir string, runner sys.Runner) (*StatusReport, error)
	ImportCert     func(cfgPath, outDir, certFile, keyFile string) (cert.Status, error)
	SelfSignedCert func(cfgPath, outDir string, extraHosts []string, now time.Time) (cert.Status, error)
	RenewCert      func(ctx context.Context, opts RenewCertOptions) (RenewCertResult, error)
	Runner         sys.Runner
}

func (d SetupDeps) withDefaults() SetupDeps {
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
	cfgPath := fs.String("config", DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return runSetupWithDeps(*cfgPath, *outDir, stdin, stdout, stderr, SetupDeps{})
}

func runSetupWithDeps(cfgPath, outDir string, stdin io.Reader, stdout, stderr io.Writer, deps SetupDeps) error {
	deps = deps.withDefaults()
	cfgPath = strings.TrimSpace(cfgPath)
	if cfgPath == "" {
		cfgPath = DefaultConfigPath
	}
	outDir = normalizeOutDir(outDir)

	// Existing config must never be overwritten: hand off directly to management menu.
	if _, err := os.Stat(cfgPath); err == nil {
		fmt.Fprintf(stdout, "检测到已有配置文件 %s，保留现有配置并进入管理菜单。\n", cfgPath)
		return deps.RunMenu([]string{"--config", cfgPath, "--out", outDir}, stdin, stdout, stderr)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查配置文件 %s 失败: %w", cfgPath, err)
	}

	reader := bufio.NewReader(stdin)
	fmt.Fprintln(stdout, "=== trew Server (full) 中文首装向导 ===")
	fmt.Fprintln(stdout, "说明：仅在最后一步确认后才会写入配置与启动服务；按 Ctrl+C 或直接结束输入可随时取消。")
	fmt.Fprintln(stdout)

	domain, ok, err := promptDomain(reader, stdout)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
		return nil
	}

	listenPort, ok, err := promptPort(reader, stdout, "请输入服务器实际监听端口", 443)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "已取消安装，未写入任何文件。")
		return nil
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
	fmt.Fprintf(stdout, "  运行目录:   %s\n", outDir)
	fmt.Fprintln(stdout)

	confirmed, err := promptConfirm(reader, stdout, "确认写入配置、准备证书并启动服务？[y/N]: ")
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
	if err := config.Save(cfgPath, cfg); err != nil {
		return fmt.Errorf("写入配置文件 %s 失败: %w", cfgPath, err)
	}
	fmt.Fprintf(stdout, "[1/3] 已写入配置文件 %s\n", cfgPath)

	// Prepare certificate according to selected mode.
	switch certMode {
	case config.CertSelfSigned:
		if _, err := deps.SelfSignedCert(cfgPath, outDir, nil, time.Now().UTC()); err != nil {
			return fmt.Errorf("生成自签证书失败（配置已保存在 %s）: %w", cfgPath, err)
		}
		fmt.Fprintf(stdout, "[2/3] 已生成并安装自签证书到 %s\n", filepath.Join(outDir, "certs"))
	case config.CertPEM:
		if _, err := deps.ImportCert(cfgPath, outDir, pemCertFile, pemKeyFile); err != nil {
			return fmt.Errorf("导入 PEM 证书失败（配置已保存在 %s）: %w", cfgPath, err)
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
			return fmt.Errorf("ACME HTTP-01 证书签发失败（请确认域名已解析且 80 端口可达；配置已保存在 %s）: %w", cfgPath, err)
		}
		fmt.Fprintf(stdout, "[2/3] 已通过 ACME HTTP-01 签发并安装证书到 %s\n", filepath.Join(outDir, "certs"))
	}

	if err := deps.Apply(cfgPath, outDir, deps.Runner); err != nil {
		return fmt.Errorf("应用配置并启动服务失败（可用 trew status / trew apply 排查）: %w", err)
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
	return nil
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
			return strings.ToLower(val), true, nil
		}
		fmt.Fprintln(w, "域名格式无效，请输入不含协议头、空格或路径的有效域名。")
	}
}

func isValidSetupDomain(d string) bool {
	d = strings.TrimSpace(d)
	if d == "" || len(d) > 253 || strings.ContainsAny(d, " \t/:\\") || !strings.Contains(d, ".") {
		return false
	}
	if strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	return true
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
