package core

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/stuinx/trew/internal/config"
	"github.com/stuinx/trew/internal/protocol"
)

func runClientSetup(cfgPath, outDir string, stdin io.Reader, stdout, stderr io.Writer) error {
	if strings.TrimSpace(cfgPath) == "" {
		cfgPath = DefaultConfigPath
	}
	reader := bufio.NewReader(stdin)
	menuArgs := []string{"--config", cfgPath, "--out", outDir}
	if _, err := os.Lstat(cfgPath); err == nil {
		if _, statErr := os.Stat(cfgPath); statErr != nil {
			return fmt.Errorf("目标配置路径 %s 已存在但不可读取（可能为悬空符号链接），拒绝覆盖: %w", cfgPath, statErr)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		if cfg.Role != config.RoleClient {
			return fmt.Errorf("已有 %s 配置，请用 --config 指定独立的 Client 配置路径", cfg.Role)
		}
		reinstall, err := promptExistingConfigChoice(reader, stdout, cfgPath)
		if err != nil {
			return err
		}
		if !reinstall {
			fmt.Fprintln(stdout, "保留现有配置并进入管理菜单。")
			return RunMenu(menuArgs, reader, stdout, stderr)
		}
		return runClientWizard(cfgPath, outDir, true, true, reader, stdout, stderr)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return runClientWizard(cfgPath, outDir, false, true, reader, stdout, stderr)
}

func runClientWizard(cfgPath, outDir string, reinstall, enterMenu bool, reader *bufio.Reader, stdout, stderr io.Writer) error {
	menuArgs := []string{"--config", cfgPath, "--out", outDir}
	if reinstall {
		fmt.Fprintln(stdout, "=== trew Client 重新运行安装向导 ===")
		fmt.Fprintf(stdout, "说明：仅在最后一步确认后才会将原配置备份至 %s.bak 并写入新配置。\n", cfgPath)
	} else {
		fmt.Fprintln(stdout, "=== trew Client 首装 ===")
		fmt.Fprintln(stdout, "先保存配置，再从菜单应用并确认接管。")
	}
	fmt.Fprint(stdout, "LAN 网卡名（可选，仅记录）：")
	iface, ok, err := readLine(reader)
	if err != nil || !ok {
		return err
	}
	var lan netip.Prefix
	for {
		fmt.Fprint(stdout, "LAN IPv4 网段（例如 192.168.50.0/24，留空取消）：")
		value, ok, err := readLine(reader)
		if err != nil || !ok || value == "" {
			return err
		}
		lan, err = netip.ParsePrefix(value)
		if err == nil && lan.Addr().Is4() && lan.Bits() > 0 {
			break
		}
		fmt.Fprintln(stdout, "请输入有效的 IPv4 LAN 网段。")
	}

	cfg := config.DefaultClientConfig()
	cfg.Client.LANIface = iface
	cfg.Client.LANCIDR = lan.Masked().String()
	for {
		fmt.Fprint(stdout, "节点链接文件路径（每行一个链接，回车跳过）：")
		path, ok, err := readLine(reader)
		if err != nil || !ok {
			return err
		}
		if path == "" {
			break
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(stdout, "无法读取节点文件，请重新输入路径。")
			continue
		}
		result := protocol.ParseBatch(string(raw))
		if len(result.Nodes) == 0 {
			fmt.Fprintln(stdout, "文件里没有可识别的节点链接。")
			continue
		}
		fmt.Fprintf(stdout, "识别到 %d 个节点，%d 行无效。\n", len(result.Nodes), len(result.Errors))
		appendClientNodes(cfg.Client, result.Nodes)
		break
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	prompt := "保存 Client 配置并进入菜单？[y/N] "
	if reinstall {
		prompt = "确认备份原配置、写入新 Client 配置？[y/N] "
	}
	confirmed, err := promptConfirm(reader, stdout, prompt)
	if err != nil || !confirmed {
		return err
	}
	if reinstall {
		if err := backupAndReplaceConfig(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "已备份原配置至 %s.bak 并写入新配置。\n", cfgPath)
	} else {
		if err := saveConfigNoClobber(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "已保存配置。")
	}
	if enterMenu {
		return RunMenu(menuArgs, reader, stdout, stderr)
	}
	return nil
}
