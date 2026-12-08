#!/bin/sh
OUT=""
USER_FILE=""
PASS_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -oN)
      shift
      OUT="$1"
      ;;
    -U)
      shift
      USER_FILE="$1"
      ;;
    -P)
      shift
      PASS_FILE="$1"
      ;;
  esac
  shift
done
if [ -z "$USER_FILE" ] || [ ! -f "$USER_FILE" ] || [ -z "$PASS_FILE" ] || [ ! -f "$PASS_FILE" ]; then
  exit 1
fi
USER=$(head -n 1 "$USER_FILE")
PASS=$(head -n 1 "$PASS_FILE")
if [ -n "$OUT" ]; then
  printf "Discovered credentials for ssh on 127.0.0.1 22/tcp:\n127.0.0.1 22/tcp ssh: '%s' '%s'\n" "$USER" "$PASS" > "$OUT"
fi
exit 0
