package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/menu"
	"github.com/stuinx/trew/internal/sys"
)

func RunMenu(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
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
	heading := "trew Server | 服务端"
	options := "   1. 刷新状态\n   2. 查看节点\n   3. 新增节点\n   4. 导出分享链接\n   5. 证书管理\n   6. 应用配置"
	services := sys.AllServerServices
	if client {
		heading = "trew Client | 客户端"
		options = "   1. 刷新状态\n   2. 查看节点\n   3. 批量导入节点\n   4. 同步分流规则\n   5. 应用配置并接管\n   6. 确认接管\n   7. 恢复接管前状态"
		services = sys.AllClientServices
	}
	if terminal, ok := stdout.(*os.File); ok && !*noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		if info, err := terminal.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			heading = "\x1b[1;36m" + heading + "\x1b[0m"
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
	apply := func(rollback bool) error {
		action := Apply
		prompt, done := "应用当前配置？", "配置已应用。"
		if rollback {
			action = Rollback
			prompt, done = "回滚到上一份已生效配置？", "已回滚配置。"
		}
		if client {
			prompt += " 此操作可能中断网络。"
			done = fmt.Sprintf("请立即验证网络，然后选择 6 确认接管。恢复计时自接管开始，限时 %d 秒。", int(sys.DefaultTakeoverTimeout.Seconds()))
		}
		return perform(prompt, done, func() error { return action(*cfgPath, *outDir, nil) })
	}
	return menu.Run(input, stdout, heading, options, func() {
		printMenuStatus(stdout, *cfgPath, *outDir, services)
	}, func(choice string) error {
		switch choice {
		case "88", "00":
			args, label := []string(nil), "检查并安装更新？"
			if choice == "00" {
				args, label = []string{"--automatic"}, "启用每日自动更新？"
			}
			return perform(label, "", func() error { return RunUpdate(args, stdout, stderr) })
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
			return clientMenuAction(choice, *cfgPath, *outDir, input, stdout)
		}
		if choice == "6" {
			return apply(false)
		}
		return serverMenuAction(choice, *cfgPath, *outDir, input, stdout, stderr)
	})
}

func printMenuStatus(out io.Writer, cfgPath, outDir string, services []string) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(out, err)
		return
	}
	status, err := Status(cfgPath, outDir, nil)
	if err != nil {
		fmt.Fprintln(out, err)
		return
	}
	active := "尚未完成应用"
	if status.Current != "" {
		active = filepath.Base(status.Current)
	}
	rollback := "无"
	if status.HasPrev {
		rollback = "可用（高级操作）"
	}
	fmt.Fprintf(out, "  生效版本  %s | 回滚 %s\n", active, rollback)
	if cfg.Client != nil && cfg.Role == config.RoleClient {
		c := cfg.Client
		fmt.Fprintf(out, "  LAN       %s %s\n  DNS       %s | 节点 %d 个\n", c.LANIface, c.LANCIDR, c.DNS.Listen, len(c.Nodes))
		if _, err := os.Stat(filepath.Join(outDir, sys.TakeoverUndoFilename)); err == nil {
			fmt.Fprintln(out, "  接管待确认 | 6 确认 / 7 恢复")
		}
	} else {
		fmt.Fprintf(out, "  域名      %s | %s | 节点 %d 个\n", cfg.Server.Domain, cfg.Server.Preset, len(cfg.Server.Inbounds))
		if st := status.Cert; st != nil && st.Present && !st.NotAfter.IsZero() {
			fmt.Fprintf(out, "  证书到期  %s\n", st.NotAfter.Format("2006-01-02"))
		}
	}
	for _, service := range services {
		if state := status.Services[service]; state != "" {
			fmt.Fprintf(out, "  %-15s %s\n", service, state)
		}
	}
	fmt.Fprintln(out)
}

func clientMenuAction(choice, cfgPath, outDir string, input *bufio.Reader, out io.Writer) error {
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
	case "3":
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
	case "4":
		if _, err := SyncClientRules(context.Background(), outDir, "", ""); err != nil {
			return err
		}
		fmt.Fprintln(out, "分流规则已同步。")
	default:
		return errors.New("无效选项")
	}
	return nil
}

func serverMenuAction(choice, cfgPath, outDir string, input *bufio.Reader, out, errOut io.Writer) error {
	switch choice {
	case "2":
		nodes, err := ListServerNodes(cfgPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "服务端节点（%d 个）\n", len(nodes))
		for _, node := range nodes {
			state := "停用"
			if node.Enabled {
				state = "启用"
			}
			fmt.Fprintf(out, "  %q  %s  %s\n", node.ID, node.Protocol, state)
		}
	case "3":
		fmt.Fprint(out, "协议 1. VLESS XHTTP  2. VLESS REALITY  3. VMess WS  0. 取消：")
		val, ok, err := readLine(input)
		if err != nil || !ok || val == "0" || val == "" {
			return err
		}
		proto := map[string]string{"1": config.InboundVLESSXHTTP, "2": config.InboundVLESSReality, "3": config.InboundVMessWS}[val]
		if proto == "" {
			return errors.New("无效协议选项")
		}
		node, err := AddServerNode(cfgPath, AddNodeOptions{Protocol: proto})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已保存节点 %q，应用配置后生效。\n", node.ID)
	case "4":
		fmt.Fprint(out, "节点 ID（回车导出全部）：")
		id, ok, err := readLine(input)
		if err != nil || !ok {
			return err
		}
		ok, err = promptConfirm(input, out, "分享链接包含访问凭证，确认显示？ [y/N] ")
		if err != nil || !ok {
			return err
		}
		nodes, err := ExportServerNodes(cfgPath, id, "")
		if err != nil {
			return err
		}
		for _, node := range nodes {
			fmt.Fprintln(out, node.URI)
		}
	case "5":
		fmt.Fprint(out, "证书 1. 查看  2. 续期  3. 导入 PEM  0. 返回：")
		val, ok, err := readLine(input)
		if err != nil || !ok || val == "0" || val == "" {
			return err
		}
		flags := []string{"--config", cfgPath, "--out", outDir}
		switch val {
		case "1":
			return runServerCert(append([]string{"inspect"}, flags...), out, errOut)
		case "2":
			ok, err := promptConfirm(input, out, "发起 ACME 续期检查？ [y/N] ")
			if err != nil || !ok {
				return err
			}
			return runServerCert(append([]string{"renew", "--if-due"}, flags...), out, errOut)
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
			return runServerCert(append([]string{"import", "--cert", certPath, "--key", keyPath}, flags...), out, errOut)
		default:
			return errors.New("无效证书选项")
		}
	default:
		return errors.New("无效选项")
	}
	return nil
}
