// Package menu renders the classic numbered terminal menu.
package menu

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

func Run(in io.Reader, out io.Writer, color bool, status func(), action func(string) error) error {
	input := bufio.NewScanner(in)
	heading := "trew"
	if color {
		heading = "\x1b[1;36mtrew\x1b[0m"
	}
	advanced := false
	for {
		fmt.Fprintln(out, "\n"+heading)
		status()
		if advanced {
			fmt.Fprintln(out, "Advanced Operations\n  1. Preflight\n  2. Apply Configuration\n  3. Roll Back\n  0. Back")
		} else {
			fmt.Fprintln(out, "  1. Status\n  88. Update\n  00. Enable Automatic Updates\n  99. Advanced Operations\n  0. Exit")
		}
		fmt.Fprint(out, "Select: ")
		if !input.Scan() {
			return input.Err()
		}
		choice := strings.TrimSpace(input.Text())
		if choice == "0" {
			if !advanced {
				return nil
			}
			advanced = false
			continue
		}
		if !advanced && choice == "99" {
			advanced = true
			continue
		}
		if !advanced && choice == "1" {
			continue
		}
		if advanced {
			choice = "advanced-" + choice
		}
		if err := action(choice); err != nil {
			fmt.Fprintln(out, err)
		}
	}
}
