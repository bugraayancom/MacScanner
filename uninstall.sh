#!/bin/bash
# Removes MacScanner.app and its reports.
set -u
rm -rf "$HOME/Applications/MacScanner.app" && echo "removed ~/Applications/MacScanner.app"
if [ -d "$HOME/Library/Logs/MacScanner" ]; then
  printf 'Also delete saved reports in ~/Library/Logs/MacScanner? [y/N] '
  read -r a; case "$a" in [yY]*) rm -rf "$HOME/Library/Logs/MacScanner"; echo "reports deleted";; esac
fi
