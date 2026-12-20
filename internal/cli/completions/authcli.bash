# bash completion for authcli. Load it with:
#   source <(authcli completion bash)
# or save it once:
#   authcli completion bash > ~/.local/share/bash-completion/completions/authcli
# Completes commands, flags and flag values. It never opens the vault, so account names are not
# completed (that would need the key).

_authcli() {
  local cur prev words cword
  if declare -F _init_completion >/dev/null 2>&1; then
    _init_completion || return
  else
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    words=("${COMP_WORDS[@]}")
    cword=$COMP_CWORD
  fi

  local commands="init add ls code watch rename tag rm import export import-backup doctor completion version help"
  local global="--dir --no-color --help"

  # The command is the first word that isn't a global flag (or --dir's value).
  local cmd="" i
  for ((i = 1; i < cword; i++)); do
    case "${words[i]}" in
      --dir) ((i++)) ;;
      -*) ;;
      *) cmd="${words[i]}"; break ;;
    esac
  done

  case "$prev" in
    --dir) COMPREPLY=($(compgen -d -- "$cur")); return ;;
    --uri-file|-o) COMPREPLY=($(compgen -f -- "$cur")); return ;;
    --backend) COMPREPLY=($(compgen -W "auto keychain passphrase" -- "$cur")); return ;;
    --type) COMPREPLY=($(compgen -W "totp hotp" -- "$cur")); return ;;
    --algorithm) COMPREPLY=($(compgen -W "SHA1 SHA256 SHA512" -- "$cur")); return ;;
    --digits) COMPREPLY=($(compgen -W "6 7 8" -- "$cur")); return ;;
    --issuer|--account|--period|--counter|--tag|--add|--rm) return ;;
  esac

  if [[ -z "$cmd" ]]; then
    if [[ "$cur" == -* ]]; then
      COMPREPLY=($(compgen -W "$global" -- "$cur"))
    else
      COMPREPLY=($(compgen -W "$commands" -- "$cur"))
    fi
    return
  fi

  local flags=""
  case "$cmd" in
    init) flags="--backend" ;;
    add) flags="--issuer --account --type --algorithm --digits --period --counter --tag --uri-file --force" ;;
    ls) flags="--tag --json" ;;
    code) flags="--copy" ;;
    rename) flags="--issuer --account" ;;
    tag) flags="--add --rm" ;;
    rm) flags="--yes -y" ;;
    import) flags="--dry-run --force" ;;
    export) flags="-o --force" ;;
    import-backup) flags="--merge --replace" ;;
    completion) COMPREPLY=($(compgen -W "bash zsh fish" -- "$cur")); return ;;
    help) COMPREPLY=($(compgen -W "$commands" -- "$cur")); return ;;
  esac

  if [[ "$cur" == -* ]]; then
    COMPREPLY=($(compgen -W "$flags $global" -- "$cur"))
    return
  fi
  case "$cmd" in
    import|import-backup) COMPREPLY=($(compgen -f -- "$cur")) ;;
  esac
}

complete -F _authcli authcli
