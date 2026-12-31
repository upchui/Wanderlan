#!/usr/bin/env bash
# Adds .deb packages to the APT repository in a gh-pages checkout and signs
# it. Runs inside the `aptrepo` image (see docker/Dockerfile):
#
#   docker run --rm --network none -v "$PWD:/w" -w /w \
#     -e APT_GPG_PRIVATE_KEY -e APT_GPG_PASSPHRASE \
#     wanderlan-aptrepo scripts/apt-repo.sh <pages-dir> <deb>...
#
# It needs no network. The apt-publish action mounts the scripts, key.gpg
# and the packages read-only and only the pages directory writable.
#
# Layout: <pages>/key.gpg, <pages>/apt/dists/stable/{Release,InRelease,Release.gpg},
# <pages>/apt/dists/stable/main/binary-{amd64,arm64}/Packages(.gz) and their
# copies by-hash/SHA256/<sha256> (with those of the last hour, listed in
# <pages>/apt/by-hash.replaced),
# <pages>/apt/pool/main/w/wanderlan/*.deb. Older packages stay in the pool,
# so `apt install wanderlan=<version>` can downgrade.
#
# Retention: every push to main is a version of its own (1.3.7, named
# exactly like the version, see scripts/version.sh); per architecture only
# the newest KEEP of them (default 20) stay. Tagged releases, listed in
# KEEP_FOREVER ("0.1.0 1.0.7"; a Debian revision like the old 0.1.0-1 is
# ignored), stay forever, and so do those of LAST_FOR_OLDER, tagged or not: the
# last versions for older kernels, 1.3.31 for those before 6.6 and 1.5.3 for 6.6
# to 6.11. Builds of the old scheme (0.2.0+57.gc256ea5-1) are
# older than every 1.x and go first.
#
# A new package that is not newer than every one of its architecture in the
# pool (other than a tagged release) fails the run before anything is
# written, and so does one newer than a version of LAST_FOR_OLDER while that is
# not published.
set -euo pipefail

# Each version that packaging/debian/preinst names is here (compared by
# scripts/test-apt-repo.sh), and so is each of crates/wanderlan-core/src/kernel.rs
# (its test compares it with preinst).
LAST_FOR_OLDER="1.3.31 1.5.3"
# The signing key (docs/releases.md); key.gpg in the repository holds its
# public part.
KEY_FPR=F6C400CF318BFD47E3A6B8A77BC2D7AE669982D4

pages="${1:?usage: apt-repo.sh <pages-dir> <deb>...}"
shift
mkdir -p "$pages"
pages=$(cd "$pages" && pwd)   # absolute: the script changes directories below
: "${APT_GPG_PRIVATE_KEY:?the armored private signing key must be in APT_GPG_PRIVATE_KEY}"
keep="${KEEP:-20}"
forever=" ${KEEP_FOREVER:-} $LAST_FOR_OLDER "
key_fpr="${APT_KEY_FPR:-$KEY_FPR}"
key_file=$(realpath -e -- "${APT_KEY_FILE:-$(dirname "$0")/../key.gpg}" 2>/dev/null) \
  || { echo "error: no public key ${APT_KEY_FILE:-key.gpg}; nothing was published" >&2; exit 1; }
# (Names from the branch may hold control characters: not printed as such.)
die() { echo "error: ${*//[^[:print:]]/?}; nothing was published" >&2; exit 1; }
[[ $key_fpr =~ ^[0-9A-F]{40}$ ]] || die "APT_KEY_FPR is no fingerprint (40 hexadecimal digits)"

pool="$pages/apt/pool/main/w/wanderlan"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -m 700 "$work/anchor" "$work/gnupg"
export GNUPGHOME="$work/gnupg"

# The trust anchor: key.gpg holds the signing key and nothing else.
gpg --homedir "$work/anchor" --batch --quiet --import "$key_file"
anchors=$(gpg --homedir "$work/anchor" --batch --with-colons --list-keys \
  | awk -F: '$1 == "pub" {p = 1; next} p && $1 == "fpr" {print $10; p = 0}')
[ "$anchors" = "$key_fpr" ] || die "$key_file holds other keys than $key_fpr"
gpg --homedir "$work/anchor" --batch --export "$key_fpr" > "$work/keyring.gpg"

# The repository as published must be the one this key signed: the next
# signature would vouch for whatever else is there. InRelease carries
# exactly one good signature of the key; the indices it names have the
# hashes it gives; every file in the pool is one of the packages they list,
# with its hash; no file is there that a publication does not make (also no
# .gitignore or .gitattributes, which would change what gets committed), and
# nothing is a symbolic link. Without an InRelease (a new repository) the pool must
# be empty, or the maintainer takes its packages as they are with
# APT_BOOTSTRAP=1.
apt="$pages/apt"
[ -z "$(find "$pages" -type l -print -quit)" ] || die "the repository holds a symbolic link"
unknown=$( (cd "$pages" && find . -path ./.git -prune -o -type f -print) | grep -Ev \
  '^\./(\.nojekyll|index\.html|key\.gpg|apt/by-hash\.replaced|apt/dists/stable/(Release|InRelease|Release\.gpg|main/binary-(amd64|arm64)/(Packages|Packages\.gz|by-hash/SHA256/[0-9a-f]{64}))|apt/pool/main/w/wanderlan/wanderlan_[^/]+_(amd64|arm64)\.deb)$' || true)
[ -z "$unknown" ] || die "the repository holds files no publication makes: $(head -n 3 <<<"$unknown" | tr '\n' ' ')"
declare -A signed=()
if [ -e "$apt/dists/stable/InRelease" ]; then
  unsigned="InRelease does not carry exactly one good signature of $key_fpr"
  status=$(gpgv --keyring "$work/keyring.gpg" --status-fd 1 --output "$work/Release" \
    "$apt/dists/stable/InRelease" 2>/dev/null) || die "$unsigned"
  if grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY) ' <<<"$status" \
    || [ "$(awk -v k="$key_fpr" '$2 == "VALIDSIG" && $NF == k {n++} $2 == "VALIDSIG" {all++} END {print n "/" all}' <<<"$status")" != 1/1 ]; then
    die "$unsigned"
  fi
  for arch in amd64 arm64; do
    index="main/binary-$arch/Packages"
    want=$(awk -v f="$index" '/^SHA256:/ {s = 1; next} /^[^ ]/ {s = 0} s && $3 == f {print $1}' "$work/Release")
    have=$(sha256sum 2>/dev/null < "$apt/dists/stable/$index" | cut -d' ' -f1)
    if [ -z "$want" ] || [ "$want" != "$have" ]; then
      die "$index is not the one InRelease signs"
    fi
    while read -r hash file; do
      [[ $hash =~ ^[0-9a-f]{64}$ && $file =~ ^pool/main/w/wanderlan/wanderlan_[^/]+_(amd64|arm64)\.deb$ ]] \
        || die "the signed $index lists a file that is no package of wanderlan"
      signed[$file]=$hash
    done < <(awk 'BEGIN {RS = ""; FS = "\n"} {
        f = ""; h = ""
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^Filename: /) f = substr($i, 11)
          if ($i ~ /^SHA256: /) h = substr($i, 9)
        }
        print h, f
      }' "$apt/dists/stable/$index")
  done
elif [ -n "$(find "$apt/pool" -type f -print -quit 2>/dev/null)" ] && [ "${APT_BOOTSTRAP:-}" != 1 ]; then
  die "the repository has packages but no InRelease (APT_BOOTSTRAP=1 takes them as they are)"
fi
if [ -e "$apt/dists/stable/InRelease" ] || [ "${APT_BOOTSTRAP:-}" != 1 ]; then
  while IFS= read -r -d '' path; do
    file=${path#"$apt/"}
    [ -f "$path" ] || die "$file in the pool is no file"
    [ "${signed[$file]:-}" = "$(sha256sum < "$path" | cut -d' ' -f1)" ] \
      || die "$file in the pool is not one the signed indices list with its hash"
  done < <(find "$apt/pool" -mindepth 1 ! -type d -print0 2>/dev/null)
fi
printf '%s\n' "$APT_GPG_PRIVATE_KEY" | gpg --batch --quiet --import
gpg --batch --list-secret-keys "$key_fpr" >/dev/null 2>&1 \
  || die "the private key in APT_GPG_PRIVATE_KEY is not $key_fpr"
mkdir -p "$pool"

# Reads versions (one per line) and prints them newest first, in dpkg order.
newest_first() {
  local sorted=() v i placed
  while read -r v; do
    [ -n "$v" ] || continue
    placed=0
    for i in "${!sorted[@]}"; do
      if dpkg --compare-versions "$v" gt "${sorted[$i]}"; then
        sorted=("${sorted[@]:0:$i}" "$v" "${sorted[@]:$i}")
        placed=1
        break
      fi
    done
    [ "$placed" = 1 ] || sorted+=("$v")
  done
  if [ "${#sorted[@]}" -gt 0 ]; then printf '%s\n' "${sorted[@]}"; fi
}

# The versions in the pool for architecture $1, newest first.
in_pool() {
  find "$pool" -maxdepth 1 -name "wanderlan_*_$1.deb" -printf '%f\n' \
    | sed -n "s/^wanderlan_\(.*\)_$1\.deb\$/\1/p" | newest_first
}

# Versions never go back: a new package must be newer than every package of
# its architecture in the pool. apt never takes an older one as an update,
# so the sites would stay on the newest published version (a version of
# scripts/version.sh that went back, a build of an older commit). Only a
# tagged release (KEEP_FOREVER) may come again: the release run publishes
# its tag, maybe after newer commits. Checked before anything is written.
for deb in "$@"; do
  name=$(basename "$deb")
  [ ! -e "$pool/$name" ] || continue
  v=$(dpkg-deb -f "$deb" Version)
  arch=$(dpkg-deb -f "$deb" Architecture)
  case "$forever" in *" ${v%-*} "*) continue ;; esac
  newest=$(in_pool "$arch" | sed -n 1p)
  if [ -n "$newest" ] && ! dpkg --compare-versions "$v" gt "$newest"; then
    echo "error: $name ($v) is not newer than $newest, the newest $arch package in the repository; nothing was published" >&2
    exit 1
  fi
  for last in $LAST_FOR_OLDER; do
    if [ -n "$newest" ] && dpkg --compare-versions "$v" gt "$last" \
      && [ ! -e "$pool/wanderlan_${last}_$arch.deb" ]; then
      echo "error: $name ($v) leaves boxes with an older kernel to $last, which is not in the repository ($arch); nothing was published" >&2
      exit 1
    fi
  done
done

# A published file never changes: apt clients that already know its hash
# would reject it. Adding the same version again (a re-run) keeps the
# published file.
for deb in "$@"; do
  name=$(basename "$deb")
  if [ ! -e "$pool/$name" ]; then
    cp -v "$deb" "$pool/"
  elif cmp -s "$deb" "$pool/$name"; then
    echo "$name is already published"
  else
    echo "warning: $name is already published with different content; the published file stays" >&2
  fi
done

for arch in amd64 arm64; do
  n=0
  while read -r v; do
    case "$forever" in *" ${v%-*} "*) continue ;; esac
    n=$((n + 1))
    if [ "$n" -gt "$keep" ]; then
      rm -v "$pool/wanderlan_${v}_${arch}.deb"
    fi
  done < <(in_pool "$arch")
done

sign() {
  if [ -n "${APT_GPG_PASSPHRASE:-}" ]; then
    gpg --batch --yes --pinentry-mode loopback --passphrase "$APT_GPG_PASSPHRASE" --default-key "$key_fpr" --digest-algo SHA512 "$@"
  else
    gpg --batch --yes --default-key "$key_fpr" --digest-algo SHA512 "$@"
  fi
}

cd "$pages/apt"
for arch in amd64 arm64; do
  dir="dists/stable/main/binary-$arch"
  mkdir -p "$dir"
  apt-ftparchive --arch "$arch" packages pool/main/w/wanderlan > "$dir/Packages"
  gzip -9 -n -k -f "$dir/Packages"
done
# The indices also by hash (Acquire-By-Hash): apt fetches Packages(.gz)
# under the hash its InRelease names, so an InRelease and an index of two
# publications never meet (GitHub Pages and other caches keep each file on
# its own, for up to 10 minutes). SHA256 only, like Debian's archive: one
# copy per index. The Release of the run before is not one of them.
# apt-ftparchive keeps only the newest three copies of a directory by
# itself; By-Hash-Keep leaves the removal to the hour below.
rm -f dists/stable/Release dists/stable/InRelease dists/stable/Release.gpg
apt-ftparchive \
  -o APT::FTPArchive::DoByHash=true \
  -o APT::FTPArchive::By-Hash-Keep=100000 \
  -o APT::FTPArchive::Release::MD5=false \
  -o APT::FTPArchive::Release::SHA1=false \
  -o APT::FTPArchive::Release::SHA512=false \
  -o APT::FTPArchive::Release::Origin=wanderlan \
  -o APT::FTPArchive::Release::Label=wanderlan \
  -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
  -o APT::FTPArchive::Release::Components=main \
  -o APT::FTPArchive::Release::Description="wanderlan APT repository" \
  release dists/stable > "$work/Release.new"
mv "$work/Release.new" dists/stable/Release
sign --clearsign -o dists/stable/InRelease dists/stable/Release
sign --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release

# The copies of earlier indices stay an hour after they were replaced, for
# a client that got an InRelease from before. by-hash.replaced holds when
# each was replaced ("<seconds> <path>"); the current ones are not in it.
# It comes from the published branch: a line that is not a time and the
# path of an index by hash is dropped before any arithmetic.
now=$(date +%s)
current=$(awk '/^SHA256:/ {s = 1; next} /^[^ ]/ {s = 0}
  s {d = $3; sub(/[^\/]*$/, "", d); print "dists/stable/" d "by-hash/SHA256/" $1}' dists/stable/Release)
declare -A replaced=()
if [ -f by-hash.replaced ]; then
  while read -r t f; do
    if [[ $t =~ ^[0-9]{1,12}$ && $f =~ ^dists/stable/main/binary-(amd64|arm64)/by-hash/SHA256/[0-9a-f]{64}$ ]]; then
      replaced[$f]=$t
    else
      echo "warning: by-hash.replaced: dropped a line that is no time and index by hash" >&2
    fi
  done < by-hash.replaced
fi
while read -r f; do
  if grep -qxF "$f" <<<"$current"; then continue; fi
  t=${replaced[$f]:-$now}
  if [ $((now - 10#$t)) -gt 3600 ]; then rm "$f"; else echo "$t $f"; fi
done < <(find dists -path '*/by-hash/*' -type f | sort) > by-hash.replaced.new
mv by-hash.replaced.new by-hash.replaced

cd "$pages"
cp "$key_file" key.gpg
touch .nojekyll
cat > index.html <<HTML
<!doctype html>
<meta charset="utf-8">
<title>wanderlan APT repository</title>
<h1>wanderlan APT repository</h1>
<p>Debian 13, Ubuntu 24.04, Proxmox VE 9, Raspberry Pi OS (amd64, arm64), with Linux 6.12 or later (<code>uname -r</code>):</p>
<pre>
sudo sh -c 'set -e; dir=\$(mktemp -d); trap "rm -rf \$dir" EXIT
  curl -fsSL https://upchui.github.io/Wanderlan/key.gpg -o \$dir/key.asc
  gpg --homedir \$dir --batch --quiet --with-colons --show-keys \$dir/key.asc | awk -F: "
    /^pub:/ {n++; p = 1; next} p &amp;&amp; /^fpr:/ {f = \\\$10; p = 0}
    END {exit !(n == 1 &amp;&amp; f == \\"$key_fpr\\")}"
  gpg --dearmor &lt;\$dir/key.asc &gt;\$dir/key.gpg
  install -m 644 \$dir/key.gpg /usr/share/keyrings/wanderlan.gpg'
echo "deb [signed-by=/usr/share/keyrings/wanderlan.gpg] https://upchui.github.io/Wanderlan/apt stable main" | sudo tee /etc/apt/sources.list.d/wanderlan.list
sudo apt update &amp;&amp; sudo apt install wanderlan
</pre>
<p>Newer versions refuse to install on an older kernel and leave the box as it is. Install a newer one (Ubuntu 24.04 with its 6.8: <code>sudo apt install linux-generic-hwe-24.04</code>; Raspberry Pi OS with 6.6: <code>sudo apt full-upgrade</code>; then reboot), or stay on the last version for that kernel: ${LAST_FOR_OLDER#* } with Linux 6.6 to 6.11</p>
<pre>
sudo apt install wanderlan=${LAST_FOR_OLDER#* }
sudo apt-mark hold wanderlan
</pre>
<p>and ${LAST_FOR_OLDER%% *} with one before 6.6 (Debian 12 with its own 6.1, Raspberry Pi OS with 6.1 or 5.15)</p>
<pre>
sudo apt install wanderlan=${LAST_FOR_OLDER%% *}
sudo apt-mark hold wanderlan
</pre>
<p>See <a href="https://github.com/upchui/Wanderlan">github.com/upchui/Wanderlan</a>.</p>
HTML
echo "Repository updated; packages in the pool:"
ls -1 "$pool"
