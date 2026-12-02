#!/bin/bash
# Run the hardlinked probe and coreutils from an MSYS2-runtime bash, by path and through PATH.
dir=$1
cd "$dir" || exit 1
echo "-- ./z_last.exe"; ./z_last.exe || true
echo "-- z_last through PATH"; PATH="$dir:$PATH" z_last || true
echo "-- ./echo.exe hello"; ./echo.exe hello || true
echo "-- echo.exe through PATH"; PATH="$dir:$PATH" echo.exe hello || true
