#!/usr/bin/env bash
# Investigation, not to be merged: for each opt-level of aws-lc-sys, how long
# its C code takes to build, how long a signature takes, and how long
# removing_a_stopped_relay_is_quick takes to remove the stopped relay.
set -uo pipefail

export RUST_LOG=error
runs=10
summary=()

# Reads numbers, one on each line, and prints "min/median/max (n=count)".
stats() {
  awk 'NF' | sort -n | awk '{ a[NR] = $1 }
    END { if (NR) printf "%d/%d/%d (n=%d)", a[1], a[int((NR + 1) / 2)], a[NR], NR; else printf "none" }'
}

# Prints the seconds the aws-lc-sys build script ran in the last build with
# --timings. It builds the C code.
c_build_time() {
  awk '/"name": /     { name = $2 }
       /"mode": /     { mode = $2 }
       /"duration": / { if (name ~ /"aws-lc-sys"/ && mode ~ /"run-custom-build"/) { sub(",", "", $2); print $2 } }' \
    target/cargo-timings/cargo-timing.html
}

for level in 0 1 2 3; do
  cfg=(--locked --config "profile.dev.package.aws-lc-sys.opt-level=$level")

  echo "::group::opt-level $level: build"
  start=$SECONDS
  cargo test "${cfg[@]}" --timings -p cheesecloth-core --test timing --no-run
  c_build=$(c_build_time)
  cargo test "${cfg[@]}" -p cheesecloth-daemon --test cluster --no-run
  build=$((SECONDS - start))
  echo "::endgroup::"

  echo "::group::opt-level $level: signatures"
  probe=$(cargo test "${cfg[@]}" -p cheesecloth-core --test timing -- --nocapture 2>&1)
  echo "$probe"
  sign=$(grep -o 'sign 16 KiB.*' <<<"$probe")
  check=$(grep -o 'check the signature.*' <<<"$probe")
  echo "::endgroup::"

  echo "::group::opt-level $level: the removal test alone, $runs runs"
  alone=""
  for _ in $(seq "$runs"); do
    out=$(cargo test "${cfg[@]}" -p cheesecloth-daemon --test cluster -- \
      --exact removing_a_stopped_relay_is_quick --show-output 2>&1)
    grep -E 'removal took|panicked|test result' <<<"$out"
    alone+=$(grep -o 'removal took [0-9]* ms' <<<"$out" | grep -o '[0-9]\+')$'\n'
  done
  echo "::endgroup::"

  echo "::group::opt-level $level: all cluster tests together, 2 runs"
  together=""
  for _ in 1 2; do
    out=$(cargo test "${cfg[@]}" -p cheesecloth-daemon --test cluster -- --show-output 2>&1)
    grep -E 'removal took|panicked|test result' <<<"$out"
    together+=$(grep -o 'removal took [0-9]* ms' <<<"$out" | grep -o '[0-9]\+')$'\n'
  done
  echo "::endgroup::"

  summary+=("opt-level $level: aws-lc-sys build script ${c_build:-?}s, rebuild of the two tests ${build}s")
  summary+=("  $sign")
  summary+=("  $check")
  summary+=("  removal alone, min/median/max ms: $(stats <<<"$alone")")
  summary+=("  removal beside the other cluster tests, min/median/max ms: $(stats <<<"$together")")
done

echo "=== Summary ==="
printf '%s\n' "${summary[@]}"
