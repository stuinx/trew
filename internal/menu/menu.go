// Package menu renders the numbered terminal menu.
package menu

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

func Run(input *bufio.Reader, out io.Writer, heading, options string, status func(), action func(string) error) error {
	return runLoop(input, out, heading, options+"\n  88. 检查并安装更新\n  00. 启用自动更新\n  99. 高级操作\n   0. 退出", "请选择：", true, status, action)
}

// RunCustom renders a caller-defined menu where all choices (including "1") are dispatched directly to action.
func RunCustom(input *bufio.Reader, out io.Writer, heading, options, prompt string, status func(), action func(string) error) error {
	if prompt == "" {
		prompt = "请选择："
	}
	return runLoop(input, out, heading, options, prompt, false, status, action)
}

func runLoop(input *bufio.Reader, out io.Writer, heading, options, prompt string, oneRefreshes bool, status func(), action func(string) error) error {
	advanced := false
	for {
		if heading != "" {
			fmt.Fprintln(out, "\n"+heading)
		} else {
			fmt.Fprintln(out)
		}
		if advanced {
			fmt.Fprintln(out, "高级操作\n  1. 环境检查\n  2. 应用配置\n  3. 回滚配置\n  0. 返回")
		} else {
			status()
			fmt.Fprintln(out, options)
		}
		fmt.Fprint(out, prompt)
		line, err := input.ReadString('\n')
		if err != nil && (err != io.EOF || len(line) == 0) {
			if err == io.EOF {
				return nil
			}
			return err
		}
		choice := strings.TrimSpace(line)
		switch {
		case choice == "0":
			if !advanced {
				return nil
			}
			advanced = false
			continue
		case !advanced && choice == "99":
			advanced = true
			continue
		case !advanced && (choice == "" || (oneRefreshes && choice == "1")):
			continue
		case advanced:
			choice = "advanced-" + choice
		}
		if err := action(choice); err != nil {
			fmt.Fprintf(out, "操作失败：%v\n", err)
		} else {
			advanced = false
		}
	}
}
