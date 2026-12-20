# fish completion for authcli. Load it with:
#   authcli completion fish | source
# or save it once:
#   authcli completion fish > ~/.config/fish/completions/authcli.fish
# Completes commands, flags and flag values. It never opens the vault, so account names are not
# completed (that would need the key).

set -l commands init add ls code watch rename tag rm import export import-backup doctor completion version help

complete -c authcli -f
complete -c authcli -l dir -r -a '(__fish_complete_directories)' -d 'Data directory'
complete -c authcli -l no-color -d 'No colour in the output'
complete -c authcli -s h -l help -d 'Show help'

complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a init -d 'Create the vault and choose where its key is kept'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a add -d 'Add an account'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a ls -d 'List accounts'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a code -d "Print an account's current code"
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a watch -d 'Show matching codes live'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a rename -d "Change an account's issuer or account name"
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a tag -d "Add or remove an account's tags"
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a rm -d 'Remove an account'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a import -d 'Import from QR images, otpauth:// URIs or a Google Authenticator export'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a export -d 'Write an encrypted backup'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a import-backup -d 'Restore or merge from an encrypted backup'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a doctor -d 'Check the vault, its key and the machine'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a completion -d 'Print a shell completion script'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a version -d 'Print the version'
complete -c authcli -n "not __fish_seen_subcommand_from $commands" -a help -d 'Show help'

complete -c authcli -n '__fish_seen_subcommand_from init' -l backend -x -a 'auto keychain passphrase' -d 'Where the vault key is kept'

complete -c authcli -n '__fish_seen_subcommand_from add' -l issuer -x -d 'Issuer'
complete -c authcli -n '__fish_seen_subcommand_from add' -l account -x -d 'Account'
complete -c authcli -n '__fish_seen_subcommand_from add' -l type -x -a 'totp hotp' -d 'OTP type'
complete -c authcli -n '__fish_seen_subcommand_from add' -l algorithm -x -a 'SHA1 SHA256 SHA512' -d 'HMAC algorithm'
complete -c authcli -n '__fish_seen_subcommand_from add' -l digits -x -a '6 7 8' -d 'Code length'
complete -c authcli -n '__fish_seen_subcommand_from add' -l period -x -d 'TOTP period in seconds'
complete -c authcli -n '__fish_seen_subcommand_from add' -l counter -x -d 'HOTP counter'
complete -c authcli -n '__fish_seen_subcommand_from add' -l tag -x -d 'Tag'
complete -c authcli -n '__fish_seen_subcommand_from add' -l uri-file -r -F -d 'File with one otpauth:// URI, or - for stdin'
complete -c authcli -n '__fish_seen_subcommand_from add' -l force -d 'Replace an existing account'

complete -c authcli -n '__fish_seen_subcommand_from ls' -l tag -x -d 'Only accounts with this tag'
complete -c authcli -n '__fish_seen_subcommand_from ls' -l json -d 'Print JSON'

complete -c authcli -n '__fish_seen_subcommand_from code' -l copy -d 'Copy the code, cleared after 20 s'

complete -c authcli -n '__fish_seen_subcommand_from rename' -l issuer -x -d 'New issuer'
complete -c authcli -n '__fish_seen_subcommand_from rename' -l account -x -d 'New account'

complete -c authcli -n '__fish_seen_subcommand_from tag' -l add -x -d 'Add a tag'
complete -c authcli -n '__fish_seen_subcommand_from tag' -l rm -x -d 'Remove a tag'

complete -c authcli -n '__fish_seen_subcommand_from rm' -s y -l yes -d 'Do not ask'

complete -c authcli -n '__fish_seen_subcommand_from import' -F
complete -c authcli -n '__fish_seen_subcommand_from import' -l dry-run -d 'Report without saving'
complete -c authcli -n '__fish_seen_subcommand_from import' -l force -d 'Replace existing accounts'

complete -c authcli -n '__fish_seen_subcommand_from export' -s o -r -F -d 'Backup file to write'
complete -c authcli -n '__fish_seen_subcommand_from export' -l force -d 'Replace an existing file'

complete -c authcli -n '__fish_seen_subcommand_from import-backup' -F
complete -c authcli -n '__fish_seen_subcommand_from import-backup' -l merge -d 'Keep existing accounts (default)'
complete -c authcli -n '__fish_seen_subcommand_from import-backup' -l replace -d 'Overwrite existing accounts'

complete -c authcli -n '__fish_seen_subcommand_from completion' -x -a 'bash zsh fish'
complete -c authcli -n '__fish_seen_subcommand_from help' -x -a "$commands"
