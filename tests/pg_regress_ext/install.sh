#!/usr/bin/env bash
# Builds and installs the extensions tests/pg_regress_ext needs into the Postgres of $PG_CONFIG:
# pgvecto.rs (Postgres 14-17), pgvector and ParadeDB's pg_search. The pgrx extensions pin their
# own pgrx, so each is built with its own toolchain and cargo-pgrx.
#   PG_CONFIG=~/.pgrx/17.x/pgrx-install/bin/pg_config tests/pg_regress_ext/install.sh
set -euo pipefail

PG_CONFIG=${PG_CONFIG:-pg_config}
PG_CONFIG=$(command -v "$PG_CONFIG")
PG_MAJOR=$("$PG_CONFIG" --version | sed -E 's/^PostgreSQL ([0-9]+).*/\1/')
WORK=${WORK:-$HOME/.pgrx/ext-src}
PGVECTORS_TAG=v0.4.0
PGVECTOR_TAG=v0.8.7
PG_SEARCH_TAG=v0.26.5
PG_SEARCH_PGRX=0.19.3
mkdir -p "$WORK"

clone() { [ -d "$WORK/$2" ] || git clone --depth 1 --branch "$3" "https://github.com/$1.git" "$WORK/$2"; }

clone tensorchord/pgvecto.rs pgvecto.rs "$PGVECTORS_TAG"
(
  cd "$WORK/pgvecto.rs"
  export PGRX_PG_CONFIG_PATH=$PG_CONFIG
  cargo build --package pgvectors --lib --features "pg$PG_MAJOR" --release
  if [ "$(uname)" = Darwin ]; then
    lib=target/release/libvectors.dylib
    # tools/schema-codegen.sh lists symbols with GNU nm; Mach-O symbols carry an extra `_`.
    sed -e 's/nm -D -g $SO_FILEPATH | grep "T __pgrx_internals_" | awk .{print $3}./nm -g $SO_FILEPATH | grep " T ___pgrx_internals_" | awk "{print substr(\\$3, 2)}"/' \
      -e 's/done <<< \$(\(.*\))$/done <<< "$(\1)"/' tools/schema-codegen.sh > target/schema-codegen.sh
  else
    lib=target/release/libvectors.so
    cp tools/schema-codegen.sh target/schema-codegen.sh
  fi
  CONTROL_FILEPATH=./vectors.control SO_FILEPATH=$lib bash target/schema-codegen.sh > target/embed.rs
  PGRX_EMBED=target/embed.rs cargo rustc --package pgvectors --bin pgrx_embed_pgvectors \
    --features "pg$PG_MAJOR" --release -- --cfg pgrx_embed
  CARGO_PKG_VERSION=0.0.0 target/release/pgrx_embed_pgvectors | expand -t 4 > target/schema.sql
  version=${PGVECTORS_TAG#v}
  ext=$("$PG_CONFIG" --sharedir)/extension
  cp "$lib" "$("$PG_CONFIG" --pkglibdir)/vectors.${lib##*.}"
  cp target/schema.sql "$ext/vectors--$version.sql"
  sed "s/@CARGO_VERSION@/$version/" vectors.control > "$ext/vectors.control"
)

# pg_search requires pgvector.
clone pgvector/pgvector pgvector "$PGVECTOR_TAG"
make -C "$WORK/pgvector" PG_CONFIG="$PG_CONFIG" -j"$(getconf _NPROCESSORS_ONLN)" install

clone paradedb/paradedb paradedb "$PG_SEARCH_TAG"
(
  cd "$WORK/paradedb"
  tools=$HOME/.pgrx/tools/$PG_SEARCH_PGRX
  [ -x "$tools/bin/cargo-pgrx" ] || cargo install --locked --root "$tools" cargo-pgrx --version "$PG_SEARCH_PGRX"
  cd pg_search
  PATH=$tools/bin:$PATH cargo pgrx install --release --pg-config "$PG_CONFIG" \
    --no-default-features --features "pg$PG_MAJOR"
)
