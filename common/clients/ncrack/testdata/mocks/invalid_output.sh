#!/bin/sh
while [ $# -gt 0 ]; do
  if [ "$1" = "-oN" ]; then
    shift
    printf "127.0.0.1 99999/tcp ssh: 'root' 'toor'\n" > "$1"
  fi
  shift
done
exit 0
