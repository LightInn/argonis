#!/bin/sh
# Installe ou met à jour le binaire, puis lance l'assistant de configuration.
#
#   sudo ./deploy/install.sh ./argonis                          assistant (questions)
#   sudo ./deploy/install.sh ./argonis --yes                    sans question
#   sudo ./deploy/install.sh ./argonis secondaire --token argonis1.…
#
# Les options après le binaire sont celles de "argonis setup".
set -eu

BIN=${1:-./argonis}
[ $# -gt 0 ] && shift

[ "$(id -u)" -eq 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binaire introuvable : $BIN (lancez d'abord make build)" >&2; exit 1; }

install -m 0755 "$BIN" /usr/local/bin/argonis

# Avec "curl … | sudo sh", l'entrée standard est le script : l'assistant lit le terminal.
if [ -t 0 ]; then
	exec /usr/local/bin/argonis setup "$@"
elif (exec </dev/tty) 2>/dev/null; then
	exec /usr/local/bin/argonis setup "$@" </dev/tty
else
	exec /usr/local/bin/argonis setup --yes "$@"
fi
