package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/stuinx/trew/internal/cert"
	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/menu"
	"github.com/stuinx/trew/internal/sys"
)

const (
	serverMenuBanner = "============SERVER=============="
	clientMenuBanner = "============CLIENT=============="

	serverMenuOptions = `    1. 安装 / 重装 trew
    2. 节点管理（新增 / 修改 / 启停 / 删除）
    3. 修改域名与证书
    4. 修改节点 Path 与 UUID
   11. 打印节点信息与分享链接
   44. 端口转发 / RproxyS 设置
   88. 更新 trew
   00. 自动更新开关（[Y] 开启 / [N] 关闭）
   99. 高级操作（环境检查 / 应用配置 / 回滚配置）
    0. 退出`

	clientMenuOptions = `    1. 安装 / 重装 trew
    2. 节点管理（查看 / 批量导入）
    3. 同步分流规则
    5. 应用配置并接管
    6. 确认接管
    7. 恢复接管前状态
    8. 修改 Web 面板端口
    9. 修改 Web 面板密码
   88. 更新 trew
   00. 自动更新开关（[Y] 开启 / [N] 关闭）
   99. 高级操作（环境检查 / 应用配置 / 回滚配置）
    0. 退出`
)

type menuDeps struct {
	Apply             func(cfgPath, outDir string, runner sys.Runner) error
	Rollback          func(cfgPath, outDir string, runner sys.Runner) error
	Status            func(cfgPath, outDir string, runner sys.Runner) (*StatusReport, error)
	SelfSignedCert    func(cfgPath, outDir string, extraHosts []string, now time.Time) (cert.Status, error)
	RunServerCert     func(args []string, stdout, stderr io.Writer) error
	SyncClientRules   func(ctx context.Context, outDir, adblockURL, geoDir string) (any, error)
	AutoUpdateEnabled func() bool
	ToggleAutoUpdate  func(enable bool, stdout, stderr io.Writer) error
	OSVersion         func() string
	KernelVersion     func() string
	SetupDeps         SetupDeps
}

func (d menuDeps) withDefaults() menuDeps {
	if d.Apply == nil {
		d.Apply = Apply
	}
	if d.Rollback == nil {
		d.Rollback = Rollback
	}
	if d.Status == nil {
		d.Status = Status
	}
	if d.SelfSignedCert == nil {
		d.SelfSignedCert = GenerateServerSelfSignedCert
	}
	if d.RunServerCert == nil {
		d.RunServerCert = runServerCert
	}
	if d.SyncClientRules == nil {
		d.SyncClientRules = func(ctx context.Context, outDir, adblockURL, geoDir string) (any, error) {
			return SyncClientRules(ctx, outDir, adblockURL, geoDir)
		}
	}
	if d.AutoUpdateEnabled == nil {
		d.AutoUpdateEnabled = detectAutoUpdateEnabled
	}
	if d.ToggleAutoUpdate == nil {
		d.ToggleAutoUpdate = func(enable bool, stdout, stderr io.Writer) error {
			if enable {
				return RunUpdate([]string{"--automatic"}, stdout, stderr)
			}
			fmt.Fprintln(stdout, "已记录关闭请求；如已启用 systemd timer / cron，请执行 systemctl disable --now trew-update.timer 或移除 /etc/periodic/daily/trew-update。")
			return nil
		}
	}
	if d.OSVersion == nil {
		d.OSVersion = detectOSVersion
	}
	if d.KernelVersion == nil {
		d.KernelVersion = detectKernelVersion
	}
	if d.SetupDeps.Apply == nil {
		d.SetupDeps.Apply = d.Apply
	}
	if d.SetupDeps.Status == nil {
		d.SetupDeps.Status = d.Status
	}
	if d.SetupDeps.SelfSignedCert == nil {
		d.SetupDeps.SelfSignedCert = d.SelfSignedCert
	}
	d.SetupDeps = d.SetupDeps.withDefaults()
	return d
}

func detectAutoUpdateEnabled() bool {
	for _, p := range []string{
		"/etc/systemd/system/trew-update.timer",
		"/etc/cron.d/trew-update",
		"/etc/periodic/daily/trew-update",
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func detectOSVersion() string {
	data, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				v := strings.TrimPrefix(line, "PRETTY_NAME=")
				v = strings.Trim(v, `"'`)
				if v != "" {
					return v
				}
			}
		}
	}
	return runtime.GOOS + "/" + runtime.GOARCH
}

func detectKernelVersion() string {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if v := strings.TrimSpace(string(data)); v != "" {
			return v
		}
	}
	return runtime.GOOS + "-" + runtime.GOARCH
}

func serviceStatusBadge(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "active", "running", "started":
		return "[ ✓ ]"
	case "failed", "error", "deactivating", "inactive", "stopped", "dead":
		return "[ ✕ ]"
	case "not-found", "unknown", "":
		return "[ - ]"
	default:
		return "[ ! ]"
	}
}

func RunMenu(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runMenuWithDeps(args, stdin, stdout, stderr, menuDeps{})
}

func runMenuWithDeps(args []string, stdin io.Reader, stdout, stderr io.Writer, deps menuDeps) error {
	deps = deps.withDefaults()
	fs := newFS("menu", stderr)
	cfgPath := fs.String("config", DefaultConfigPath, "path to config.json")
	outDir := fs.String("out", sys.DefaultOutDir, "runtime output directory")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	*outDir = normalizeOutDir(*outDir)
	input := bufio.NewReader(stdin)
	client := cfg.Role == config.RoleClient
	options := serverMenuOptions
	services := sys.AllServerServices
	if client {
		options = clientMenuOptions
		services = sys.AllClientServices
	}
	useColor := false
	if terminal, ok := stdout.(*os.File); ok && !*noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		if info, err := terminal.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			useColor = true
		}
	}
	perform := func(prompt, done string, action func() error) error {
		ok, err := promptConfirm(input, stdout, prompt+" [y/N] ")
		if err != nil || !ok {
			return err
		}
		if err := action(); err != nil {
			return err
		}
		if done != "" {
			fmt.Fprintln(stdout, done)
		}
		return nil
	}
	applyNow := func() error {
		ok, err := promptConfirmDefaultYes(input, stdout, "立即应用配置？ [Y/n] ")
		if err != nil || !ok {
			return err
		}
		if err := deps.Apply(*cfgPath, *outDir, nil); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "配置已应用。")
		return nil
	}
	apply := func(rollback bool) error {
		action := deps.Apply
		prompt, done := "应用当前配置？", "配置已应用。"
		if rollback {
			action = deps.Rollback
			prompt, done = "回滚到上一份已生效配置？", "已回滚配置。"
		}
		if client {
			prompt += " 此操作可能中断网络。"
			done = fmt.Sprintf("请立即验证网络，然后选择 6 确认接管。恢复计时自接管开始，限时 %d 秒。", int(sys.DefaultTakeoverTimeout.Seconds()))
		}
		return perform(prompt, done, func() error { return action(*cfgPath, *outDir, nil) })
	}
	return menu.RunCustom(input, stdout, "", options, "请选择：", func() {
		printMenuStatusWithDeps(stdout, *cfgPath, *outDir, services, useColor, deps)
	}, func(choice string) error {
		switch choice {
		case "88":
			return perform("检查并安装更新？", "", func() error { return RunUpdate(nil, stdout, stderr) })
		case "00":
			fmt.Fprint(stdout, "自动更新开关（[Y] 开启 / [N] 关闭）：")
			val, ok, err := readLine(input)
			if err != nil || !ok {
				return err
			}
			v := strings.ToLower(strings.TrimSpace(val))
			switch v {
			case "y", "yes":
				return deps.ToggleAutoUpdate(true, stdout, stderr)
			case "n", "no":
				return deps.ToggleAutoUpdate(false, stdout, stderr)
			default:
				return errors.New("请输入 Y 或 N")
			}
		case "advanced-1":
			status, err := Preflight(nil)
			if err != nil {
				return err
			}
			return writeJSON(stdout, status)
		case "advanced-2":
			return apply(false)
		case "advanced-3":
			return apply(true)
		}
		if client {
			switch choice {
			case "1":
				return runClientWizard(*cfgPath, *outDir, true, false, input, stdout, stderr)
			case "5":
				return apply(false)
			case "6":
				return perform("网络已验证，确认保留当前接管？", "已确认接管。", func() error {
					return ConfirmClientTakeover(*outDir)
				})
			case "7":
				return perform("立即恢复接管前的网络状态？", "已执行接管恢复。", func() error {
					return RecoverClientTakeover(*outDir, nil)
				})
			}
			return clientMenuAction(choice, *cfgPath, *outDir, input, stdout, deps, applyNow)
		}
		switch choice {
		case "1":
			if err := runServerWizard(*cfgPath, *outDir, true, false, input, stdin, stdout, stderr, deps.SetupDeps); err != nil {
				return err
			}
			return printServerNodeDetails(stdout, *cfgPath, "")
		case "6":
			return apply(false)
		}
		return serverMenuAction(choice, *cfgPath, *outDir, input, stdout, stderr, deps, applyNow)
	})
}

func printMenuStatus(out io.Writer, cfgPath, outDir string, services []string) {
	printMenuStatusWithDeps(out, cfgPath, outDir, services, false, menuDeps{}.withDefaults())
}

func printMenuStatusWithDeps(out io.Writer, cfgPath, outDir string, services []string, useColor bool, deps menuDeps) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(out, err)
		return
	}
	status, err := deps.Status(cfgPath, outDir, nil)
	if err != nil {
		fmt.Fprintln(out, err)
		return
	}
	for _, service := range services {
		state := status.Services[service]
		badge := serviceStatusBadge(state)
		if cfg.Role == config.RoleServer && cfg.Server != nil && !cfg.Server.RproxyS.Enabled && service == sys.ServiceRproxyS {
			switch strings.ToLower(strings.TrimSpace(state)) {
			case "active", "running", "started", "failed", "error":
			default:
				badge = "[ - ]"
			}
		}
		fmt.Fprintf(out, "  %-16s %s\n", service, badge)
	}
	autoBadge := "[ - ]"
	if deps.AutoUpdateEnabled() {
		autoBadge = "[ ✓ ]"
	}
	fmt.Fprintf(out, "  %-16s %s\n", "AutoUpdate", autoBadge)
	fmt.Fprintln(out, "--------------------------------")
	fmt.Fprintf(out, "  OS:     %s\n", deps.OSVersion())
	fmt.Fprintf(out, "  Kernel: %s\n", deps.KernelVersion())
	if cfg.Role == config.RoleServer {
		if st := status.Cert; st != nil && st.Present && !st.NotAfter.IsZero() {
			fmt.Fprintf(out, "  证书到期：%s\n", st.NotAfter.Format("2006-01-02"))
		}
	}
	banner := serverMenuBanner
	if cfg.Client != nil && cfg.Role == config.RoleClient {
		banner = clientMenuBanner
	}
	if useColor {
		banner = "\x1b[1;36m" + banner + "\x1b[0m"
	}
	fmt.Fprintln(out, banner)

	active := "尚未完成应用"
	if status.Current != "" {
		active = filepath.Base(status.Current)
	}
	rollback := "无"
	if status.HasPrev {
		rollback = "可用（99 高级操作）"
	}
	fmt.Fprintf(out, "  生效版本  %s | 回滚 %s\n", active, rollback)
	if cfg.Client != nil && cfg.Role == config.RoleClient {
		c := cfg.Client
		fmt.Fprintf(out, "  LAN       %s %s\n  DNS       %s | 节点 %d 个 | Web 端口 %d\n", c.LANIface, c.LANCIDR, c.DNS.Listen, len(c.Nodes), c.Web.Port)
		if _, err := os.Stat(filepath.Join(outDir, sys.TakeoverUndoFilename)); err == nil {
			fmt.Fprintln(out, "  接管待确认 | 6 确认 / 7 恢复")
		}
	} else {
		fmt.Fprintf(out, "  域名      %s | %s | 节点 %d 个\n", cfg.Server.Domain, cfg.Server.Preset, len(cfg.Server.Inbounds))
	}
	fmt.Fprintln(out)
}

func clientMenuAction(choice, cfgPath, outDir string, input *bufio.Reader, out io.Writer, deps menuDeps, applyNow func() error) error {
	switch choice {
	case "2":
		nodes, err := ListClientNodes(cfgPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "客户端节点（%d 个）\n", len(nodes))
		for _, node := range nodes {
			fmt.Fprintf(out, "  %q\n", node.RedactedSummary())
		}
		fmt.Fprint(out, "操作 1. 批量导入节点  0. 返回：")
		sub, ok, err := readLine(input)
		if err != nil || !ok || sub == "" || sub == "0" {
			return err
		}
		if sub != "1" {
			return errors.New("无效选项")
		}
		fmt.Fprint(out, "节点链接文件路径（每行一个链接，留空取消）：")
		path, ok, err := readLine(input)
		if err != nil || !ok || path == "" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return errors.New("无法读取节点文件")
		}
		res, err := AddClientNodes(cfgPath, string(raw), true)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已保存 %d 个节点，跳过 %d 行无效链接。应用配置后生效。\n", len(res.Nodes), len(res.Errors))
	case "3":
		if _, err := deps.SyncClientRules(context.Background(), outDir, "", ""); err != nil {
			return err
		}
		fmt.Fprintln(out, "分流规则已同步。")
	case "8":
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		curPort := 443
		if cfg.Client != nil && cfg.Client.Web.Port > 0 {
			curPort = cfg.Client.Web.Port
		}
		port, ok, err := promptPort(input, out, "请输入新的 Web 面板端口", curPort)
		if err != nil || !ok {
			return err
		}
		if _, err := UpdateClientWebPort(cfgPath, port); err != nil {
			return err
		}
		fmt.Fprintf(out, "已更新 Web 面板端口为 %d。\n", port)
		return applyNow()
	case "9":
		fmt.Fprint(out, "请输入新的 Web 面板密码（至少 16 位，留空取消）：")
		pw, ok, err := readLine(input)
		if err != nil || !ok || pw == "" {
			return err
		}
		pwPath, err := UpdateClientWebPassword(cfgPath, pw)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已更新 Web 面板密码（保存于 %s，权限 0600，不回显明文）。\n", pwPath)
		return applyNow()
	default:
		return errors.New("无效选项")
	}
	return nil
}

func serverMenuAction(choice, cfgPath, outDir string, input *bufio.Reader, out, errOut io.Writer, deps menuDeps, applyNow func() error) error {
	switch choice {
	case "2":
		return serverManageNodesMenu(cfgPath, outDir, input, out, deps, applyNow)
	case "3":
		return serverDomainCertMenu(cfgPath, outDir, input, out, errOut, deps, applyNow)
	case "4":
		return serverQuickEditPathUUID(cfgPath, input, out, applyNow)
	case "11":
		return printServerNodeDetails(out, cfgPath, "")
	case "44":
		return serverRproxySMenu(cfgPath, input, out, applyNow)
	default:
		return errors.New("无效选项")
	}
}

func printServerNodeDetails(out io.Writer, cfgPath, onlyID string) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	exported, err := ExportServerNodes(cfgPath, onlyID, "")
	if err != nil {
		return err
	}
	uriByID := make(map[string]string, len(exported))
	for _, e := range exported {
		uriByID[e.ID] = e.URI
	}
	printed := 0
	for _, in := range cfg.Server.Inbounds {
		if onlyID != "" && in.ID != onlyID {
			continue
		}
		if onlyID == "" && !in.Enabled {
			continue
		}
		printed++
		port := resolvePublicPort(cfg.Server, in)
		fmt.Fprintf(out, "\n[%s] 协议: %s\n", in.ID, in.Protocol)
		fmt.Fprintf(out, "  域名:     %s\n", firstNonEmpty(in.Host, cfg.Server.Domain))
		fmt.Fprintf(out, "  端口:     %d\n", port)
		fmt.Fprintf(out, "  UUID:     %s\n", in.UUID)
		if in.Protocol == config.InboundVLESSReality {
			fmt.Fprintf(out, "  Target:   %s\n", in.RealityTarget)
			fmt.Fprintf(out, "  PublicKey:%s\n", in.PublicKey)
			fmt.Fprintf(out, "  ShortID:  %s\n", in.ShortID)
		} else {
			fmt.Fprintf(out, "  Path:     %s\n", in.Path)
		}
		if uri := uriByID[in.ID]; uri != "" {
			fmt.Fprintf(out, "  分享链接: %s\n", uri)
		}
	}
	if printed == 0 {
		fmt.Fprintln(out, "当前没有已启用的节点。")
	}
	return nil
}

func formatInboundPort(s *config.ServerConfig, in config.Inbound) string {
	if in.Protocol == config.InboundVLESSReality {
		if in.ShareMainPort {
			return "共用主端口(SNI分流)"
		}
		pub := in.PublicPort
		if pub == 0 {
			pub = in.ListenPort
		}
		if pub != in.ListenPort && pub > 0 {
			return fmt.Sprintf("独立端口 %d/%d", in.ListenPort, pub)
		}
		return fmt.Sprintf("独立端口 %d", in.ListenPort)
	}
	if in.ListenPort > 0 {
		pub := in.PublicPort
		if pub == 0 {
			pub = in.ListenPort
		}
		if pub != in.ListenPort {
			return fmt.Sprintf("独立端口 %d/%d", in.ListenPort, pub)
		}
		return fmt.Sprintf("独立端口 %d", in.ListenPort)
	}
	if s != nil && s.ListenPort > 0 {
		return fmt.Sprintf("共用主端口(%d)", s.ListenPort)
	}
	return "共用主端口"
}

func serverQuickEditPathUUID(cfgPath string, input *bufio.Reader, out io.Writer, applyNow func() error) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	nodes := cfg.Server.Inbounds
	if len(nodes) == 0 {
		return errors.New("当前没有可修改的节点")
	}
	defaultID := nodes[0].ID
	for _, n := range nodes {
		if n.ID == "main" {
			defaultID = "main"
			break
		}
	}
	id := defaultID
	if len(nodes) > 1 {
		fmt.Fprintf(out, "输入要修改的节点 ID [回车默认 %s]：", defaultID)
		val, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if val != "" {
			id = val
		}
	}
	var target *config.Inbound
	for i := range nodes {
		if nodes[i].ID == id {
			target = &nodes[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("未找到节点 %q", id)
	}
	var opts UpdateNodeOptions
	fmt.Fprintf(out, "新 UUID [回车保留原值]：")
	newUUID, ok, err := readLine(input)
	if err != nil || !ok {
		return err
	}
	if newUUID != "" {
		opts.UUID = &newUUID
	}
	if target.Protocol == config.InboundVLESSXHTTP || target.Protocol == config.InboundVMessWS {
		fmt.Fprintf(out, "新路径 Path [回车保留 %s]：", target.Path)
		newPath, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if newPath != "" {
			opts.Path = &newPath
		}
	} else {
		fmt.Fprintf(out, "新伪装目标 Target [回车保留 %s]：", target.RealityTarget)
		newTarget, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if newTarget != "" {
			opts.RealityTarget = &newTarget
		}
		fmt.Fprint(out, "新 ShortID [回车保留原值]：")
		newSID, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if newSID != "" {
			opts.ShortID = &newSID
		}
	}
	updated, err := UpdateServerNode(cfgPath, id, opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "已更新节点 %q。\n", updated.ID)
	if err := applyNow(); err != nil {
		return err
	}
	return printServerNodeDetails(out, cfgPath, updated.ID)
}

func serverManageNodesMenu(cfgPath, outDir string, input *bufio.Reader, out io.Writer, deps menuDeps, applyNow func() error) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	nodes := cfg.Server.Inbounds
	fmt.Fprintf(out, "服务端节点（%d 个）\n", len(nodes))
	for _, node := range nodes {
		state := "停用"
		if node.Enabled {
			state = "启用"
		}
		detail := node.Path
		if node.Protocol == config.InboundVLESSReality {
			detail = node.RealityTarget
		}
		fmt.Fprintf(out, "  %q  %s  %s  %s  %s\n", node.ID, node.Protocol, state, formatInboundPort(cfg.Server, node), detail)
	}
	fmt.Fprint(out, "操作 1. 新增节点  2. 修改节点  3. 启用/停用节点  4. 删除节点  0. 返回：")
	op, ok, err := readLine(input)
	if err != nil || !ok || op == "" || op == "0" {
		return err
	}
	switch op {
	case "1":
		return serverAddNodeWizard(cfgPath, outDir, input, out, deps)
	case "2":
		return serverQuickEditPathUUID(cfgPath, input, out, applyNow)
	case "3":
		fmt.Fprint(out, "输入要启用/停用的节点 ID（留空取消）：")
		id, ok, err := readLine(input)
		if err != nil || !ok || id == "" {
			return err
		}
		var cur *config.Inbound
		for i := range nodes {
			if nodes[i].ID == id {
				cur = &nodes[i]
				break
			}
		}
		if cur == nil {
			return fmt.Errorf("未找到节点 %q", id)
		}
		updated, err := SetServerNodeEnabled(cfgPath, id, !cur.Enabled)
		if err != nil {
			return err
		}
		state := "停用"
		if updated.Enabled {
			state = "启用"
		}
		fmt.Fprintf(out, "节点 %q 已切换为：%s。\n", updated.ID, state)
		return applyNow()
	case "4":
		fmt.Fprint(out, "输入要删除的节点 ID（留空取消）：")
		id, ok, err := readLine(input)
		if err != nil || !ok || id == "" {
			return err
		}
		ok, err = promptConfirm(input, out, fmt.Sprintf("确认删除节点 %q？ [y/N] ", id))
		if err != nil || !ok {
			return err
		}
		if err := DeleteServerNode(cfgPath, id); err != nil {
			return err
		}
		fmt.Fprintf(out, "已删除节点 %q。\n", id)
		return applyNow()
	default:
		return errors.New("无效节点操作")
	}
}

func serverAddNodeWizard(cfgPath, outDir string, input *bufio.Reader, out io.Writer, deps menuDeps) error {
	fmt.Fprint(out, "协议 1. VLESS XHTTP  2. VLESS REALITY  3. VMess WS  0. 取消：")
	val, ok, err := readLine(input)
	if err != nil || !ok || val == "0" || val == "" {
		return err
	}
	proto := map[string]string{
		"1": config.InboundVLESSXHTTP,
		"2": config.InboundVLESSReality,
		"3": config.InboundVMessWS,
	}[val]
	if proto == "" {
		return errors.New("无效协议选项")
	}

	var opts AddNodeOptions
	opts.Protocol = proto

	fmt.Fprint(out, "节点 ID（回车默认自动生成）：")
	id, ok, err := readLine(input)
	if err != nil || !ok {
		return err
	}
	opts.ID = id

	fmt.Fprint(out, "UUID（回车随机生成；支持粘贴旧 de_GWD UUID）：")
	uuid, ok, err := readLine(input)
	if err != nil || !ok {
		return err
	}
	opts.UUID = uuid

	if proto == config.InboundVLESSReality {
		fmt.Fprint(out, "端口模式 1. 独立端口 [默认]  2. 共用主端口 SNI 分流：")
		pm, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if pm == "2" {
			opts.ShareMainPort = true
		} else if pm == "" || pm == "1" {
			lp, ok, err := promptOptionalPort(input, out, "监听端口（回车自动分配）：", 0)
			if err != nil || !ok {
				return err
			}
			opts.ListenPort = lp
			pp, ok, err := promptOptionalPort(input, out, "公网端口（回车同监听端口）：", lp)
			if err != nil || !ok {
				return err
			}
			opts.PublicPort = pp
		} else {
			return errors.New("无效端口模式")
		}
		fmt.Fprint(out, "伪装目标 Target [默认 www.microsoft.com:443]：")
		target, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if target == "" {
			target = "www.microsoft.com:443"
		}
		opts.RealityTarget = target

		fmt.Fprint(out, "ShortID（回车随机生成）：")
		sid, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		opts.ShortID = sid
	} else {
		fmt.Fprint(out, "路径 Path（回车随机生成，支持输入 /xxxx 或自动补前导 /）：")
		path, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if path != "" && !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		opts.Path = path

		fmt.Fprint(out, "端口模式 1. 共用主端口 [默认]  2. 独立端口：")
		pm, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		if pm == "2" {
			lp, ok, err := promptPort(input, out, "请输入监听端口", 8443)
			if err != nil || !ok {
				return err
			}
			opts.ListenPort = lp
			pp, ok, err := promptPort(input, out, "请输入公网端口（非 NAT 直接回车）", lp)
			if err != nil || !ok {
				return err
			}
			opts.PublicPort = pp
		} else if pm != "" && pm != "1" {
			return errors.New("无效端口模式")
		}
	}

	// Print non-sensitive summary (never echoes private keys).
	fmt.Fprintln(out)
	fmt.Fprintln(out, "--- 新增节点摘要 ---")
	fmt.Fprintf(out, "  协议:   %s\n", opts.Protocol)
	if opts.ID != "" {
		fmt.Fprintf(out, "  节点ID: %s\n", opts.ID)
	} else {
		fmt.Fprintln(out, "  节点ID: (自动生成)")
	}
	if opts.UUID != "" {
		fmt.Fprintln(out, "  UUID:   (已指定自定义值)")
	} else {
		fmt.Fprintln(out, "  UUID:   (随机生成)")
	}
	if proto == config.InboundVLESSReality {
		if opts.ShareMainPort {
			fmt.Fprintln(out, "  端口:   共用主端口 (SNI 分流)")
		} else if opts.ListenPort > 0 {
			fmt.Fprintf(out, "  端口:   独立端口 %d (公网 %d)\n", opts.ListenPort, opts.PublicPort)
		} else {
			fmt.Fprintln(out, "  端口:   独立端口 (自动分配)")
		}
		fmt.Fprintf(out, "  Target: %s\n", opts.RealityTarget)
		if opts.ShortID != "" {
			fmt.Fprintf(out, "  ShortID: %s\n", opts.ShortID)
		} else {
			fmt.Fprintln(out, "  ShortID: (随机生成)")
		}
	} else {
		if opts.Path != "" {
			fmt.Fprintf(out, "  Path:   %s\n", opts.Path)
		} else {
			fmt.Fprintln(out, "  Path:   (随机生成)")
		}
		if opts.ListenPort > 0 {
			fmt.Fprintf(out, "  端口:   独立端口 %d (公网 %d)\n", opts.ListenPort, opts.PublicPort)
		} else {
			fmt.Fprintln(out, "  端口:   共用主端口")
		}
	}
	fmt.Fprintln(out)

	confirmed, err := promptConfirmDefaultYes(input, out, "确认保存并立即应用配置？ [Y/n] ")
	if err != nil || !confirmed {
		if err == nil {
			fmt.Fprintln(out, "已取消新增节点。")
		}
		return err
	}
	node, err := AddServerNode(cfgPath, opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "已保存节点 %q。\n", node.ID)
	if err := deps.Apply(cfgPath, outDir, nil); err != nil {
		return err
	}
	fmt.Fprintln(out, "配置已应用。")
	return printServerNodeDetails(out, cfgPath, node.ID)
}

func serverRproxySMenu(cfgPath string, input *bufio.Reader, out io.Writer, applyNow func() error) error {
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "L4 端口转发（%d 条）\n", len(cfg.Server.L4Relays))
	for _, r := range cfg.Server.L4Relays {
		st := "停用"
		if r.Enabled {
			st = "启用"
		}
		fmt.Fprintf(out, "  %q  %s  %s  %s  :%d -> %s:%d\n", r.ID, st, r.Network, r.Engine, r.ListenPort, r.TargetHost, r.TargetPort)
	}
	rp := cfg.Server.RproxyS
	state := "停用"
	if rp.Enabled {
		state = "启用"
	}
	tlsLabel := "关闭"
	if rp.TLS {
		tlsLabel = "启用"
	}
	uuidLabel := "(未配置)"
	if strings.TrimSpace(rp.UUID) != "" {
		uuidLabel = "(已配置)"
	}
	fmt.Fprintf(out, "RproxyS 隧道状态：%s（隧道端口 %d，TLS %s，UUID %s，映射 %d 条）\n", state, rp.TunnelPort, tlsLabel, uuidLabel, len(rp.Mappings))
	for _, m := range rp.Mappings {
		fmt.Fprintf(out, "  :%d -> %s:%d (%s)\n", m.ExtPort, m.IntIP, m.IntPort, m.Protocol)
	}
	fmt.Fprint(out, "操作 1. 新增端口转发  2. 删除端口转发  3. 配置并启用 RproxyS 隧道  4. 新增 RproxyS 端口映射  5. 删除 RproxyS 端口映射  6. 停用 RproxyS  0. 返回：")
	val, ok, err := readLine(input)
	if err != nil || !ok || val == "" || val == "0" {
		return err
	}
	switch val {
	case "1":
		fmt.Fprint(out, "目标地址 host:port（或仅输入主机）：")
		rawTarget, ok, err := readLine(input)
		if err != nil || !ok || rawTarget == "" {
			return err
		}
		targetHost, targetPort := rawTarget, 0
		if idx := strings.LastIndex(rawTarget, ":"); idx > 0 {
			targetHost = strings.TrimSpace(rawTarget[:idx])
			p, perr := strconv.Atoi(strings.TrimSpace(rawTarget[idx+1:]))
			if perr == nil && p >= 1 && p <= 65535 {
				targetPort = p
			}
		}
		if targetPort == 0 {
			p, ok, err := promptPort(input, out, "目标端口", 443)
			if err != nil || !ok {
				return err
			}
			targetPort = p
		}
		lp, ok, err := promptPort(input, out, "本地监听端口", 30443)
		if err != nil || !ok {
			return err
		}
		proto, ok, err := promptRelayProtocol(input, out)
		if err != nil || !ok {
			return err
		}
		fmt.Fprint(out, "引擎 1. nginx [默认]  2. nftables：")
		engVal, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		engine := "nginx"
		if engVal == "2" {
			engine = "nftables"
		} else if engVal != "" && engVal != "1" {
			return errors.New("无效引擎选项")
		}
		relay, err := AddServerL4Relay(cfgPath, config.L4Relay{
			Enabled:    true,
			Engine:     engine,
			Network:    proto,
			ListenPort: lp,
			TargetHost: targetHost,
			TargetPort: targetPort,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已保存端口转发 %q（:%d -> %s:%d）。\n", relay.ID, relay.ListenPort, relay.TargetHost, relay.TargetPort)
		return applyNow()
	case "2":
		fmt.Fprint(out, "输入要删除的端口转发 ID（留空取消）：")
		id, ok, err := readLine(input)
		if err != nil || !ok || id == "" {
			return err
		}
		if err := DeleteServerL4Relay(cfgPath, id); err != nil {
			return err
		}
		fmt.Fprintf(out, "已删除端口转发 %q。\n", id)
		return applyNow()
	case "3":
		defPort := rp.TunnelPort
		if defPort == 0 {
			defPort = 24443
		}
		tp, ok, err := promptPort(input, out, "RproxyS 隧道端口", defPort)
		if err != nil || !ok {
			return err
		}
		fmt.Fprint(out, "UUID（回车保留原值或自动随机生成）：")
		uuid, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		useTLS, err := promptConfirmDefaultYes(input, out, "启用 TLS？ [Y/n] ")
		if err != nil {
			return err
		}
		updated, err := ConfigureServerRproxyS(cfgPath, tp, uuid, useTLS, true)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已配置并启用 RproxyS 隧道（端口 %d，TLS %v）。\n", updated.TunnelPort, updated.TLS)
		return applyNow()
	case "4":
		extPort, ok, err := promptPort(input, out, "外部端口", 28080)
		if err != nil || !ok {
			return err
		}
		fmt.Fprint(out, "内网目标 IP：")
		intIP, ok, err := readLine(input)
		if err != nil || !ok || intIP == "" {
			return err
		}
		intPort, ok, err := promptPort(input, out, "内网目标端口", 8080)
		if err != nil || !ok {
			return err
		}
		proto, ok, err := promptRelayProtocol(input, out)
		if err != nil || !ok {
			return err
		}
		if err := AddServerRproxySMapping(cfgPath, config.PortMapping{
			Protocol: proto,
			ExtPort:  extPort,
			IntIP:    intIP,
			IntPort:  intPort,
		}); err != nil {
			return err
		}
		fmt.Fprintf(out, "已新增 RproxyS 端口映射 :%d -> %s:%d (%s)。\n", extPort, intIP, intPort, proto)
		return applyNow()
	case "5":
		extPort, ok, err := promptPort(input, out, "输入要删除的映射外部端口", 28080)
		if err != nil || !ok {
			return err
		}
		if err := DeleteServerRproxySMapping(cfgPath, extPort); err != nil {
			return err
		}
		fmt.Fprintf(out, "已删除外部端口 %d 的 RproxyS 映射。\n", extPort)
		return applyNow()
	case "6":
		if _, err := SetServerRproxySEnabled(cfgPath, false); err != nil {
			return err
		}
		fmt.Fprintln(out, "已停用 RproxyS。")
		return applyNow()
	default:
		return errors.New("无效选项")
	}
}

func promptRelayProtocol(r *bufio.Reader, w io.Writer) (string, bool, error) {
	fmt.Fprint(w, "协议 1. tcp [默认]  2. udp  3. tcp,udp：")
	val, ok, err := readLine(r)
	if err != nil || !ok {
		return "", false, err
	}
	switch val {
	case "", "1":
		return "tcp", true, nil
	case "2":
		return "udp", true, nil
	case "3":
		return "tcp,udp", true, nil
	default:
		return "", false, errors.New("无效协议选项")
	}
}

func promptOptionalPort(r *bufio.Reader, w io.Writer, label string, def int) (int, bool, error) {
	for {
		fmt.Fprint(w, label)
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

func serverDomainCertMenu(cfgPath, outDir string, input *bufio.Reader, out, errOut io.Writer, deps menuDeps, applyNow func() error) error {
	fmt.Fprint(out, "修改域名与证书 1. 查看证书  2. ACME 续期  3. 导入 PEM  4. 修改域名与端口  5. 重新生成自签证书  0. 返回：")
	val, ok, err := readLine(input)
	if err != nil || !ok || val == "0" || val == "" {
		return err
	}
	flags := []string{"--config", cfgPath, "--out", outDir}
	switch val {
	case "1":
		return deps.RunServerCert(append([]string{"inspect"}, flags...), out, errOut)
	case "2":
		ok, err := promptConfirm(input, out, "发起 ACME 续期检查？ [y/N] ")
		if err != nil || !ok {
			return err
		}
		return deps.RunServerCert(append([]string{"renew", "--if-due"}, flags...), out, errOut)
	case "3":
		certPath, ok, err := promptReadableFile(input, out, "证书文件路径：")
		if err != nil || !ok {
			return err
		}
		keyPath, ok, err := promptReadableFile(input, out, "私钥文件路径：")
		if err != nil || !ok {
			return err
		}
		ok, err = promptConfirm(input, out, "导入证书和私钥？ [y/N] ")
		if err != nil || !ok {
			return err
		}
		return deps.RunServerCert(append([]string{"import", "--cert", certPath, "--key", keyPath}, flags...), out, errOut)
	case "4":
		cfg, err := loadServerConfig(cfgPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "新域名或 域名:端口 [回车保留 %s]：", cfg.Server.Domain)
		rawDomain, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		domain := ""
		parsedPort := 0
		if rawDomain != "" {
			d, p, valid := parseDomainAndPort(rawDomain)
			if !valid {
				return fmt.Errorf("域名或端口格式无效: %q", rawDomain)
			}
			domain = d
			parsedPort = p
		}
		lp := parsedPort
		if lp == 0 {
			lp, ok, err = promptPort(input, out, "监听端口", cfg.Server.ListenPort)
			if err != nil || !ok {
				return err
			}
		}
		curPub := cfg.Server.PublicPort
		if curPub == 0 || parsedPort > 0 {
			curPub = lp
		}
		pp, ok, err := promptPort(input, out, "公网端口", curPub)
		if err != nil || !ok {
			return err
		}
		updated, err := UpdateServerDomainPorts(cfgPath, domain, lp, pp)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已更新域名与端口：%s (监听 %d / 公网 %d)。\n", updated.Domain, updated.ListenPort, updated.PublicPort)
		return applyNow()
	case "5":
		ok, err := promptConfirm(input, out, "重新生成并覆盖自签证书？ [y/N] ")
		if err != nil || !ok {
			return err
		}
		if _, err := deps.SelfSignedCert(cfgPath, outDir, nil, time.Now().UTC()); err != nil {
			return err
		}
		fmt.Fprintln(out, "已重新生成自签证书。")
		return applyNow()
	default:
		return errors.New("无效域名与证书选项")
	}
}
