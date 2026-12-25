#!/usr/bin/env bash
# Tests scripts/apt-repo.sh in the aptrepo image: dummy packages for commit
# builds and tagged releases are published in several rounds with a throwaway
# signing key; the test checks retention, that versions never go back, that
# the last versions for older kernels are there and stay, the indices and the
# signatures.
# Usage: scripts/test-apt-repo.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" != --inside ]; then
  docker build -q -f docker/Dockerfile --target aptrepo -t wanderlan-aptrepo . >/dev/null
  exec docker run --rm -v "$PWD:/w:ro" -w /w wanderlan-aptrepo bash scripts/test-apt-repo.sh --inside
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pages="$work/pages"
debs="$work/debs"
mkdir -p "$pages" "$debs"

# Throwaway signing key, generated for this run only.
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'wanderlan test <test@example.org>' ed25519 sign never
APT_GPG_PRIVATE_KEY=$(gpg --batch --armor --export-secret-keys)
APT_KEY_FPR=$(gpg --batch --with-colons --list-keys | awk -F: '$1 == "fpr" {print $10; exit}')
APT_KEY_FILE="$work/key.gpg"
gpg --batch --armor --export "$APT_KEY_FPR" > "$APT_KEY_FILE"
export APT_GPG_PRIVATE_KEY APT_KEY_FPR APT_KEY_FILE KEEP=3 KEEP_FOREVER="0.1.0 1.0.5"
# Another key, of no one the repository trusts.
other="$work/other"
mkdir -m 700 "$other"
gpg --homedir "$other" --batch --quiet --passphrase '' --quick-gen-key 'other <other@example.org>' ed25519 sign never
other_fpr=$(gpg --homedir "$other" --batch --with-colons --list-keys | awk -F: '$1 == "fpr" {print $10; exit}')

# Builds a minimal package wanderlan_<version>_<arch>.deb.
mkdeb() {
  local version="$1" arch="$2" dir="$work/build"
  rm -rf "$dir"
  mkdir -p "$dir/DEBIAN"
  cat > "$dir/DEBIAN/control" <<EOF
Package: wanderlan
Version: $version
Architecture: $arch
Maintainer: test <test@example.org>
Description: dummy package for the repository test
EOF
  dpkg-deb --root-owner-group -b "$dir" "$debs/wanderlan_${version}_${arch}.deb" >/dev/null
  echo "$debs/wanderlan_${version}_${arch}.deb"
}
# The pages directory is given relative, as the workflows do.
publish() {
  (cd "$work" && /w/scripts/apt-repo.sh pages "$@") > "$work/publish.log" 2>&1 \
    || { cat "$work/publish.log" >&2; fail "apt-repo.sh failed"; }
}
commit_version() { printf '%s+%d.g%07x-1' "$1" "$2" "$2"; }

# Round 1: the old scheme, a tagged release and twelve commit builds at
# once (both arches).
round=()
for arch in amd64 arm64; do
  round+=("$(mkdeb 0.1.0-1 "$arch")")
  for i in $(seq 1 12); do round+=("$(mkdeb "$(commit_version 0.2.0 "$i")" "$arch")"); done
done
publish "${round[@]}"
# 1.0.0 was published with a Debian revision (1.0.0-1), every commit after
# it as the plain version (1.0.1 < ... < 1.0.12; 1.0.9 < 1.0.10); 1.0.5
# is tagged.
publish "$(mkdeb 1.0.0-1 amd64)" "$(mkdeb 1.0.0-1 arm64)"
# The indices of 1.0.8, four publications before the last one: their
# copies by hash must still be there (see below).
indices() { # the hashes of the indices of each architecture now
  for arch in amd64 arm64; do
    for index in Packages Packages.gz; do
      echo "$arch $(sha256sum < "$pages/apt/dists/stable/main/binary-$arch/$index" | cut -d' ' -f1)"
    done
  done
}
for i in $(seq 1 12); do
  publish "$(mkdeb "1.0.$i" amd64)" "$(mkdeb "1.0.$i" arm64)"
  if [ "$i" = 8 ]; then indices > "$work/earlier"; fi
done

expected=$(printf '%s\n' 0.1.0-1 1.0.5 1.0.10 1.0.11 1.0.12 | sort)
pool="$pages/apt/pool/main/w/wanderlan"
for arch in amd64 arm64; do
  in_pool=$(find "$pool" -name "*_${arch}.deb" -printf '%f\n' | sed "s/^wanderlan_\(.*\)_${arch}\.deb\$/\1/" | sort)
  [ "$in_pool" = "$expected" ] || fail "pool ($arch) holds:"$'\n'"$in_pool"$'\n'"expected:"$'\n'"$expected"
  indexed=$(sed -n 's/^Version: //p' "$pages/apt/dists/stable/main/binary-$arch/Packages" | sort)
  [ "$indexed" = "$expected" ] || fail "Packages ($arch) lists:"$'\n'"$indexed"
  zcat "$pages/apt/dists/stable/main/binary-$arch/Packages.gz" | cmp -s - "$pages/apt/dists/stable/main/binary-$arch/Packages" \
    || fail "Packages.gz ($arch) differs from Packages"
done
echo "retention OK: tags kept, newest $KEEP versions per architecture, old builds gone"

# Publishing the same version again changes nothing, even if the new file
# differs (a re-run builds the same version again).
before=$(cd "$pool" && sha256sum ./*)
publish "$debs/wanderlan_1.0.12_amd64.deb"
[ "$before" = "$(cd "$pool" && sha256sum ./*)" ] || fail "republishing changed the pool"
mkdir -p "$work/rebuilt"
cp "$(mkdeb "1.0.12" amd64)" "$work/rebuilt/"
echo "rebuilt" > "$work/build/rebuilt"
dpkg-deb --root-owner-group -b "$work/build" "$work/rebuilt/wanderlan_1.0.12_amd64.deb" >/dev/null
cmp -s "$work/rebuilt/wanderlan_1.0.12_amd64.deb" "$pool/wanderlan_1.0.12_amd64.deb" \
  && fail "the rebuilt test package should differ"
publish "$work/rebuilt/wanderlan_1.0.12_amd64.deb"
[ "$before" = "$(cd "$pool" && sha256sum ./*)" ] || fail "a rebuilt package replaced the published one"
echo "republishing OK: published files never change"

# A version older than the newest in the pool (1.0.3 after 1.0.12, not
# tagged) fails, and the repository stays as it was.
before=$(cd "$pages" && find . -type f -exec sha256sum {} + | sort)
older=$(mkdeb 1.0.3 amd64)
if (cd "$work" && /w/scripts/apt-repo.sh pages "$older") > "$work/publish.log" 2>&1; then
  fail "publishing 1.0.3 after 1.0.12 succeeded"
fi
grep -q 'is not newer than 1.0.12' "$work/publish.log" || { cat "$work/publish.log" >&2; fail "no reason given for the refusal"; }
[ "$before" = "$(cd "$pages" && find . -type f -exec sha256sum {} + | sort)" ] || fail "a refused version changed the repository"
echo "versions OK: an older version is refused"

# The published repository is checked against the signing key first: a
# publication never signs what the key did not sign before.
rel="$pages/apt/dists/stable"
refused() { # <reason> <deb>...: refused for <reason>, the repository unchanged
  local reason="$1" before
  shift
  before=$(cd "$pages" && find . -type f -exec sha256sum {} + | sort)
  if (cd "$work" && /w/scripts/apt-repo.sh pages "$@") > "$work/publish.log" 2>&1; then
    fail "published although $reason"
  fi
  grep -qF "$reason" "$work/publish.log" || { cat "$work/publish.log" >&2; fail "no reason given: $reason"; }
  [ "$before" = "$(cd "$pages" && find . -type f -exec sha256sum {} + | sort)" ] \
    || fail "a refused publication changed the repository ($reason)"
}
next=$(mkdeb 1.0.13 amd64)
unlisted="not one the signed indices list"
cp "$(mkdeb 1.0.4 amd64)" "$pool/"
refused "$unlisted" "$next"
rm "$pool/wanderlan_1.0.4_amd64.deb"
cp "$pool/wanderlan_1.0.12_amd64.deb" "$work/published.deb"
cp "$work/rebuilt/wanderlan_1.0.12_amd64.deb" "$pool/"
refused "$unlisted" "$next"
cp "$work/published.deb" "$pool/wanderlan_1.0.12_amd64.deb"
mkdir "$pages/apt/pool/main/x"
cp "$(mkdeb 1.0.99 amd64)" "$pages/apt/pool/main/x/"
refused "files no publication makes" "$next"
rm -r "$pages/apt/pool/main/x"
ln -s ../../../../../key.gpg "$pool/wanderlan_1.0.98_amd64.deb"
refused "symbolic link" "$next"
rm "$pool/wanderlan_1.0.98_amd64.deb"
cp "$rel/main/binary-amd64/Packages.gz" "$rel/main/binary-amd64/Packages.xz"
refused "files no publication makes" "$next"
rm "$rel/main/binary-amd64/Packages.xz"
printf '* text eol=crlf\n' > "$pages/.gitattributes"
refused "files no publication makes" "$next"
rm "$pages/.gitattributes"
printf '*.deb\n' > "$pool/.gitignore"
refused "files no publication makes" "$next"
rm "$pool/.gitignore"
cp "$rel/main/binary-amd64/Packages" "$work/Packages"
printf '\n' >> "$rel/main/binary-amd64/Packages"
refused "is not the one InRelease signs" "$next"
cp "$work/Packages" "$rel/main/binary-amd64/Packages"
cp "$rel/InRelease" "$work/InRelease"
gpg --homedir "$other" --batch --yes --clearsign -o "$rel/InRelease" "$rel/Release" 2>/dev/null
refused "exactly one good signature of $APT_KEY_FPR" "$next"
both="$work/both"
mkdir -m 700 "$both"
gpg --batch --armor --export-secret-keys | gpg --homedir "$both" --batch --quiet --import
gpg --homedir "$other" --batch --armor --export-secret-keys | gpg --homedir "$both" --batch --quiet --import
gpg --homedir "$both" --batch --yes -u "$APT_KEY_FPR" -u "$other_fpr" --clearsign -o "$rel/InRelease" "$rel/Release" 2>/dev/null
refused "exactly one good signature of $APT_KEY_FPR" "$next"
rm "$rel/InRelease"
refused "packages but no InRelease" "$next"
cp -a "$pages" "$work/bootstrap"
(cd "$work" && APT_BOOTSTRAP=1 /w/scripts/apt-repo.sh bootstrap "$next") > "$work/publish.log" 2>&1 \
  || { cat "$work/publish.log" >&2; fail "APT_BOOTSTRAP=1 did not take the packages there"; }
rm -r "$work/bootstrap"
cp "$work/InRelease" "$rel/InRelease"
APT_KEY_FPR=$other_fpr refused "holds other keys than $other_fpr" "$next"
APT_GPG_PRIVATE_KEY=$(gpg --homedir "$other" --batch --armor --export-secret-keys) \
  refused "is not $APT_KEY_FPR" "$next"
echo "trust OK: only what the key signed is signed again"

# Signatures, checked in a keyring that holds only the exported public key.
verify_home="$work/verify"
mkdir -m 700 "$verify_home"
gpg --homedir "$verify_home" --batch --quiet --import "$pages/key.gpg" 2>/dev/null
good() { gpg --homedir "$verify_home" --batch --status-fd 1 --verify "$@" 2>/dev/null | grep -q '^\[GNUPG:\] GOODSIG '; }
good "$rel/InRelease" || fail "InRelease signature"
good "$rel/Release.gpg" "$rel/Release" || fail "Release.gpg signature"
grep -qx 'Suite: stable' "$rel/Release" || fail "Release lacks Suite: stable"
grep -qx 'Architectures: amd64 arm64' "$rel/Release" || fail "Release lacks the architectures"
for arch in amd64 arm64; do
  sum=$(sha256sum < "$rel/main/binary-$arch/Packages" | cut -d' ' -f1)
  grep -q " $sum .* main/binary-$arch/Packages\$" "$rel/Release" || fail "Release lacks the hash of Packages ($arch)"
done
test -f "$pages/index.html" -a -f "$pages/.nojekyll" || fail "index.html or .nojekyll missing"
cmp -s "$pages/key.gpg" "$APT_KEY_FILE" || fail "key.gpg is not the key file of the repository"
echo "indices and signatures OK"

# The install commands of index.html install the signing key and refuse
# any other (the download is a copy here: the image has no curl).
install_key() { # <key file>
  local commands
  commands=$(sed -n "/^sudo sh -c 'set -e/,/wanderlan.gpg'\$/p" "$pages/index.html" \
    | sed -e 's/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g; s/^sudo //' \
      -e "s|curl -fsSL https://upchui.github.io/Wanderlan/key.gpg -o|cp $1|")
  [ -n "$commands" ] || fail "index.html has no commands that install the key"
  rm -f /usr/share/keyrings/wanderlan.gpg
  bash -c "$commands" 2>/dev/null
}
install_key "$pages/key.gpg" || fail "the install commands of index.html failed"
gpgv --keyring /usr/share/keyrings/wanderlan.gpg "$rel/InRelease" 2>/dev/null \
  || fail "the key the install commands installed does not verify InRelease"
gpg --homedir "$other" --batch --armor --export > "$work/other.asc"
install_key "$work/other.asc" && fail "the install commands of index.html took another key"
[ ! -e /usr/share/keyrings/wanderlan.gpg ] || fail "another key was installed"
cat "$pages/key.gpg" "$work/other.asc" > "$work/both.asc"
install_key "$work/both.asc" && fail "the install commands of index.html took a second key along"
[ ! -e /usr/share/keyrings/wanderlan.gpg ] || fail "a second key was installed"
echo "install commands OK: only the signing key"

# One signing key everywhere: key.gpg, apt-repo.sh, the install commands of
# the README and of docker/Dockerfile, and the fingerprint in the README,
# docs/releases.md and docs/installation.md.
fpr=$(sed -n 's/^KEY_FPR=//p' scripts/apt-repo.sh)
spaced=$(sed -E 's/(.{4})/\1 /g; s/ $//; s/^(.{24}) /\1  /' <<<"$fpr")
repo_key="$work/repo-key"
mkdir -m 700 "$repo_key"
gpg --homedir "$repo_key" --batch --quiet --import key.gpg 2>/dev/null
[ "$(gpg --homedir "$repo_key" --batch --with-colons --list-keys | awk -F: '$1 == "fpr" {print $10}')" = "$fpr" ] \
  || fail "key.gpg is not only the key $fpr"
for file in README.md docker/Dockerfile; do
  grep -qF -- "f == \\\"$fpr\\\"" "$file" || fail "$file installs another key than $fpr"
done
for file in README.md docs/releases.md docs/installation.md; do
  grep -qF -- "$spaced" "$file" || fail "$file names another fingerprint than $spaced"
done
echo "signing key OK: $spaced everywhere"

# The indices by hash: Release says so and lists only SHA256 (not itself),
# and each index is there under its hash.
grep -qx 'Acquire-By-Hash: yes' "$rel/Release" || fail "Release lacks Acquire-By-Hash"
grep -Eq '^(MD5Sum|SHA1|SHA512):' "$rel/Release" && fail "Release lists other hashes than SHA256"
grep -q ' Release$' "$rel/Release" && fail "Release lists a Release"
by_hash() { # <arch>: the by-hash files there, by name
  find "$rel/main/binary-$1/by-hash/SHA256" -type f -printf '%f\n' | sort
}
for arch in amd64 arm64; do
  for index in Packages Packages.gz; do
    sum=$(sha256sum < "$rel/main/binary-$arch/$index" | cut -d' ' -f1)
    cmp -s "$rel/main/binary-$arch/$index" "$rel/main/binary-$arch/by-hash/SHA256/$sum" \
      || fail "$index ($arch) is not in by-hash/SHA256 under its hash"
  done
  # Those of the earlier rounds stay (replaced less than an hour ago).
  [ "$(by_hash "$arch" | wc -l)" -gt 2 ] || fail "the earlier indices ($arch) are gone at once"
done
# Also those of a few publications back: only the script removes copies
# (after an hour), not apt-ftparchive (by itself it keeps the newest three
# of a directory).
while read -r arch sum; do
  [ -f "$rel/main/binary-$arch/by-hash/SHA256/$sum" ] \
    || fail "the index $sum of 1.0.8 ($arch) is gone from by-hash within the hour"
done < "$work/earlier"
# An hour later (by-hash.replaced made older), the next publication keeps
# only its own indices and those it replaced.
for arch in amd64 arm64; do
  for index in Packages Packages.gz; do sha256sum < "$rel/main/binary-$arch/$index" | cut -d' ' -f1; done
done > "$work/replaced-now"
sed -i 's/^[0-9]*/1/' "$pages/apt/by-hash.replaced"
publish "$(mkdeb 1.0.13 amd64)" "$(mkdeb 1.0.13 arm64)"
for arch in amd64 arm64; do
  expected=$(
    for index in Packages Packages.gz; do sha256sum < "$rel/main/binary-$arch/$index" | cut -d' ' -f1; done
    grep -xFf <(by_hash "$arch") "$work/replaced-now"
  )
  [ "$(by_hash "$arch")" = "$(sort <<<"$expected")" ] \
    || fail "by-hash ($arch) holds:"$'\n'"$(by_hash "$arch")"$'\n'"expected:"$'\n'"$expected"
  [ "$(grep -c . <<<"$expected")" = 4 ] || fail "by-hash ($arch): not the new and the replaced indices"
done
grep -q "/binary-amd64/by-hash/SHA256/" "$pages/apt/by-hash.replaced" || fail "by-hash.replaced lists nothing"
# by-hash.replaced comes from the published branch: a line that is not a
# time and the path of an index by hash is dropped, never evaluated.
index=$(sha256sum < "$rel/main/binary-amd64/Packages" | cut -d' ' -f1)
printf '%s\n' "now[\$(id>$work/evaluated)] dists/stable/main/binary-amd64/by-hash/SHA256/$index" \
  "1 dists/stable/main/binary-amd64/../../../../../w/key.gpg" >> "$pages/apt/by-hash.replaced"
publish "$(mkdeb 1.0.14 amd64)" "$(mkdeb 1.0.14 arm64)"
[ ! -e "$work/evaluated" ] || fail "a line of by-hash.replaced was evaluated"
grep -q 'evaluated\|\.\./' "$pages/apt/by-hash.replaced" && fail "by-hash.replaced kept a line that is no time and index"
[ -f "$rel/main/binary-amd64/by-hash/SHA256/$index" ] || fail "the index replaced now is gone"
echo "by-hash OK: indices by hash, those of the last hour kept, older ones gone"

# The last versions for older kernels: nothing newer is published while one of
# them is missing, and they stay forever, tagged or not (KEEP_FOREVER lacks them).
read -ra lasts <<<"$(sed -n 's/^LAST_FOR_OLDER="\(.*\)"$/\1/p' scripts/apt-repo.sh)"
for v in 1.3.31 1.5.3; do
  case " ${lasts[*]} " in *" $v "*) ;; *) fail "apt-repo.sh does not keep $v for older kernels" ;; esac
done
named=$(sed -n 's/^LAST_FOR_[A-Z0-9_]*=//p' packaging/debian/preinst)
[ -n "$named" ] || fail "the preinst names no last version for older kernels"
for v in $named; do
  case " ${lasts[*]} " in *" $v "*) ;; *) fail "the preinst sends boxes with an older kernel to $v, which apt-repo.sh does not keep" ;; esac
done
newer=$(mkdeb 1000.0.0 amd64)
for last in "${lasts[@]}"; do
  before=$(cd "$pages" && find . -type f -exec sha256sum {} + | sort)
  if (cd "$work" && /w/scripts/apt-repo.sh pages "$newer") > "$work/publish.log" 2>&1; then
    fail "publishing 1000.0.0 without $last succeeded"
  fi
  grep -q "to $last, which is not in the repository" "$work/publish.log" \
    || { cat "$work/publish.log" >&2; fail "no reason given for the refusal without $last"; }
  [ "$before" = "$(cd "$pages" && find . -type f -exec sha256sum {} + | sort)" ] \
    || fail "a refused version changed the repository"
  publish "$(mkdeb "$last" amd64)" "$(mkdeb "$last" arm64)"
done
for i in $(seq 0 4); do
  publish "$(mkdeb "1000.0.$i" amd64)" "$(mkdeb "1000.0.$i" arm64)"
done
expected=$(printf '%s\n' 0.1.0-1 1.0.5 "${lasts[@]}" 1000.0.2 1000.0.3 1000.0.4 | sort)
for arch in amd64 arm64; do
  indexed=$(sed -n 's/^Version: //p' "$rel/main/binary-$arch/Packages" | sort)
  [ "$indexed" = "$expected" ] || fail "Packages ($arch) lists:"$'\n'"$indexed"$'\n'"expected:"$'\n'"$expected"
done
for v in $named; do
  grep -q "wanderlan=$v" "$pages/index.html" || fail "index.html does not name $v"
done
echo "older kernels OK: ${lasts[*]} must be there and stay"
echo "apt repository test passed"
