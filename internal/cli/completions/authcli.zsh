#compdef authcli
# zsh completion for authcli. Load it with:
#   source <(authcli completion zsh)
# or save it once as _authcli in a directory on $fpath, before compinit runs:
#   authcli completion zsh > "${fpath[1]}/_authcli"
# Completes commands, flags and flag values. It never opens the vault, so account names are not
# completed (that would need the key).

_authcli() {
  local -a commands global
  commands=(
    'init:create the vault and choose where its key is kept'
    'add:add an account'
    'ls:list accounts'
    'code:print an account'"'"'s current code'
    'watch:show matching codes live'
    'rename:change an account'"'"'s issuer or account name'
    'tag:add or remove an account'"'"'s tags'
    'rm:remove an account'
    'import:import accounts from QR images, otpauth:// URIs or a Google Authenticator export'
    'export:write an encrypted backup'
    'import-backup:restore or merge accounts from an encrypted backup'
    'doctor:check the vault, its key and the machine'
    'completion:print a shell completion script'
    'version:print the version'
    'help:show help'
  )
  global=(
    '--dir[data directory]:directory:_files -/'
    '--no-color[no colour in the output]'
    '(-h --help)'{-h,--help}'[show help]'
  )

  local curcontext="$curcontext" state line
  typeset -A opt_args

  _arguments -C $global \
    '1:command:->command' \
    '*::arg:->args' && return

  case $state in
    command)
      _describe -t commands 'authcli command' commands
      ;;
    args)
      curcontext="${curcontext%:*:*}:authcli-$words[1]:"
      case $words[1] in
        init)
          _arguments $global '--backend[where the vault key is kept]:backend:(auto keychain passphrase)' ;;
        add)
          _arguments $global \
            '--issuer[issuer]:issuer: ' \
            '--account[account]:account: ' \
            '--type[OTP type]:type:(totp hotp)' \
            '--algorithm[HMAC algorithm]:algorithm:(SHA1 SHA256 SHA512)' \
            '--digits[code length]:digits:(6 7 8)' \
            '--period[TOTP period in seconds]:period: ' \
            '--counter[HOTP counter]:counter: ' \
            '*--tag[tag]:tag: ' \
            '--uri-file[file with one otpauth:// URI, or - for stdin]:file:_files' \
            '--force[replace an existing account]' ;;
        ls)
          _arguments $global '*--tag[only accounts with this tag]:tag: ' '--json[print JSON]' '::query: ' ;;
        code)
          _arguments $global '--copy[copy the code, cleared after 20 s]' ':query: ' ;;
        watch)
          _arguments $global '::query: ' ;;
        rename)
          _arguments $global '--issuer[new issuer]:issuer: ' '--account[new account]:account: ' ':query: ' ;;
        tag)
          _arguments $global '*--add[add a tag]:tag: ' '*--rm[remove a tag]:tag: ' ':query: ' ;;
        rm)
          _arguments $global '(-y --yes)'{-y,--yes}'[do not ask]' ':query: ' ;;
        import)
          _arguments $global '--dry-run[report without saving]' '--force[replace existing accounts]' '*:file:_files' ;;
        export)
          _arguments $global '-o[backup file to write]:file:_files' '--force[replace an existing file]' ;;
        import-backup)
          _arguments $global '(--replace)--merge[keep existing accounts (default)]' \
            '(--merge)--replace[overwrite existing accounts]' ':file:_files' ;;
        completion)
          _arguments $global ':shell:(bash zsh fish)' ;;
        help)
          _describe -t commands 'authcli command' commands ;;
        *)
          _arguments $global ;;
      esac
      ;;
  esac
}

if [[ $zsh_eval_context[-1] == loadautofunc ]]; then
  _authcli "$@"
else
  compdef _authcli authcli
fi
