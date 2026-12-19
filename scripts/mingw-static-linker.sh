#!/usr/bin/env bash
args=()
has_lstdcpp=0
for a in "$@"; do
  if [ "$a" = "-lstdc++" ] || [ "$a" = "-Wl,-lstdc++" ]; then
    has_lstdcpp=1
    args+=("-Wl,-Bstatic" "-lstdc++" "-lwinpthread" "-Wl,-Bdynamic")
  else
    args+=("$a")
  fi
done
if [ "$has_lstdcpp" = "1" ]; then
  exec /usr/bin/x86_64-w64-mingw32-gcc -static-libgcc -static-libstdc++ "${args[@]}"
else
  exec /usr/bin/x86_64-w64-mingw32-gcc "${args[@]}"
fi
