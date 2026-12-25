#!/bin/sh
# Run from the repository root on the destination platform.
set -eu
cargo build --release --locked --bin unpipe
target_dir=${CARGO_TARGET_DIR:-target}
host=$(rustc -vV | sed -n 's/^host: //p')
version=$("$target_dir/release/unpipe" --version | cut -d ' ' -f 2)
archive="unpipe-$version-$host.tar.gz"
mkdir -p "$target_dir/dist"
COPYFILE_DISABLE=1 tar -czf "$target_dir/dist/$archive" -C "$target_dir/release" unpipe
cd "$target_dir/dist"
shasum -a 256 "$archive" > "$archive.sha256"
shasum -a 256 -c "$archive.sha256"
