# bash completion for authcli. Load it with:
#   source <(authcli completion bash)
# or save it once:
#   authcli completion bash > ~/.local/share/bash-completion/completions/authcli
# Completes commands, flags and values. Account names, issuers and tags come from the vault through
# "authcli __complete", which never prompts and never prints a secret: with a passphrase vault or a
# locked keychain they are just not offered.

# _authcli_values KIND [DATA-DIR]: accounts, issuers, names or tags from the vault, in any case.
# Names can hold spaces, ":" and "@", and an imported one can hold shell syntax, so this reads the
# typed word from COMP_LINE, never passes a name to compgen -W (which expands it), and escapes
# what it inserts.
_authcli_values() {
  local kind="$1" dir="$2" line="${COMP_LINE:0:COMP_POINT}"
  local typed="" quote="" broken=0 c i
  for ((i = 0; i < ${#line}; i++)); do
    c="${line:i:1}"
    if [[ -n "$quote" ]]; then
      if [[ "$c" == "$quote" ]]; then quote=""; else typed+="$c"; fi
      continue
    fi
    case "$c" in
      \\) ((i++)); typed+="${line:i:1}" ;;
      \'|\") quote="$c" ;;
      " "|$'\t') typed=""; broken=0 ;;
      *)
        typed+="$c"
        # readline replaces only what follows the last word break, so remember where that was.
        [[ "$COMP_WORDBREAKS" == *"$c"* ]] && broken=${#typed} ;;
    esac
  done
  [[ -n "$quote" ]] && broken=0

  local -a args=() starts=() holds=() found=()
  [[ -n "$dir" ]] && args=(--dir "$dir")
  local v had_nocase=0
  shopt -q nocasematch && had_nocase=1
  shopt -s nocasematch
  while IFS= read -r v; do
    if [[ "$v" == "$typed"* ]]; then
      starts+=("$v")
    elif [[ "$v" == *"$typed"* ]]; then
      holds+=("$v")
    fi
  done < <(command authcli ${args[@]+"${args[@]}"} __complete "$kind" 2>/dev/null)
  ((had_nocase)) || shopt -u nocasematch

  # Nothing starts with the word: a single account that contains it is still a safe guess. Several
  # aren't, because bash would replace the word with whatever they have in common.
  if ((${#starts[@]})); then
    found=("${starts[@]}")
  elif ((${#holds[@]} == 1 && broken == 0)); then
    found=("${holds[@]}")
  fi

  COMPREPLY=()
  for v in ${found[@]+"${found[@]}"}; do
    case "$quote" in
      \") [[ "$v" == *[\"\$\`\\!]* ]] && continue ;;
      \') [[ "$v" == *\'* ]] && continue ;;
      *) printf -v v '%q' "${v:broken}" ;;
    esac
    COMPREPLY+=("$v")
  done
}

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
  local cmd="" dir="" i
  for ((i = 1; i < cword; i++)); do
    case "${words[i]}" in
      --dir) ((i++)); dir="${words[i]/#\~\//$HOME/}" ;;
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
    --issuer) _authcli_values issuers "$dir"; return ;;
    --account) _authcli_values names "$dir"; return ;;
    --tag|--add|--rm) _authcli_values tags "$dir"; return ;;
    --period|--counter) return ;;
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
    ls|code|watch|rename|tag|rm) _authcli_values accounts "$dir" ;;
    import|import-backup) COMPREPLY=($(compgen -f -- "$cur")) ;;
  esac
}

complete -F _authcli authcli
