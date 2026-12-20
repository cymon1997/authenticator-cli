package cli

import (
	_ "embed"
	"fmt"
)

// The completion scripts (F6, ENGINEERING.md §3 and §5.2). They are static: completing account
// names would mean opening the vault, so they complete commands, flags and flag values only.
var (
	//go:embed completions/authcli.bash
	completionBash string
	//go:embed completions/authcli.zsh
	completionZsh string
	//go:embed completions/authcli.fish
	completionFish string
)

// commands is the closed command list of ENGINEERING.md §5.2, without the hidden ones. Every
// completion script must offer each of them (completion_test.go checks).
var commands = []string{
	"init", "add", "ls", "code", "watch", "rename", "tag", "rm", "import", "export",
	"import-backup", "doctor", "completion", "version", "help",
}

const completionHelp = `Usage: authcli completion bash|zsh|fish

Prints the completion script for a shell to stdout.

  bash   source <(authcli completion bash)
  zsh    source <(authcli completion zsh)      (or save it as _authcli on your $fpath)
  fish   authcli completion fish | source
`

func (a *app) cmdCompletion(args []string) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(a.stdout, completionHelp)
		return ExitOK
	}
	if len(args) != 1 {
		a.errorf("completion needs one shell: bash, zsh or fish.")
		return ExitError
	}
	var script string
	switch args[0] {
	case "bash":
		script = completionBash
	case "zsh":
		script = completionZsh
	case "fish":
		script = completionFish
	default:
		a.errorf("no completion for %q: use bash, zsh or fish.", args[0])
		return ExitError
	}
	fmt.Fprint(a.stdout, script)
	return ExitOK
}
