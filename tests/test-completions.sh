#!/usr/bin/env bash

set -eo pipefail
export LC_ALL=C

echo '1..3'
expected=$("$BWRAP" --help | awk '$1 ~ /^--/ { print $1 }' | sort -u)
test -n "$expected"

# Supply the current word normally set by bash-completion.
_init_completion() { cur=--; }
source "$G_TEST_SRCDIR/completions/bash/bwrap"
_bwrap
diff -u <(echo "$expected") <(printf '%s\n' "${COMPREPLY[@]}" | sort -u)
echo 'ok 1 - Bash completes the options from --help'

if ! command -v zsh >/dev/null; then
    echo 'ok 2 - Zsh # SKIP zsh is not installed'
    echo 'ok 3 - Zsh # SKIP zsh is not installed'
    exit 0
fi

specs=$(zsh -fc '
    fpath=("$G_TEST_SRCDIR/completions/zsh" $fpath)
    autoload -Uz _bwrap
    _arguments() { print -rl -- "$@"; }
    _bwrap
')
actual=$(printf '%s\n' "$specs" | sed -nE 's/^[^[]*(--[a-z0-9-]+)\[.*/\1/p' | sort -u)
diff -u <(echo "$expected") <(echo "$actual")
echo 'ok 2 - Zsh completes the options from --help'

for option in --bind-fd --overlay --overlay-src --ro-bind-fd --ro-overlay --tmp-overlay; do
    if ! grep -Fq -- "*$option[" <<< "$specs"; then
        echo "not ok 3 - Zsh does not offer $option more than once"
        exit 1
    fi
done
echo 'ok 3 - Zsh offers repeated fd mounts and overlays'
