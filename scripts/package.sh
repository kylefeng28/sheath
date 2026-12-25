#!/bin/sh
# Run from the repository root on the destination platform.
set -eu
case "$1" in
  sheath|unpipe) bin=$1 ;;
  *) echo "expected sheath or unpipe" >&2; exit 2 ;;
esac
cargo build --release --locked --bin "$bin"
target_dir=${CARGO_TARGET_DIR:-target}
host=$(rustc -vV | sed -n 's/^host: //p')
version=$("$target_dir/release/$bin" --version | cut -d ' ' -f 2)
archive="$bin-$version-$host.tar.gz"
mkdir -p "$target_dir/dist"
COPYFILE_DISABLE=1 tar -czf "$target_dir/dist/$archive" -C "$target_dir/release" "$bin"
cd "$target_dir/dist"
shasum -a 256 "$archive" > "$archive.sha256"
shasum -a 256 -c "$archive.sha256"
