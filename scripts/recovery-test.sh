#!/usr/bin/env bash
# Checks that files locked by stego can be recovered with the age CLI and
# tar alone (README, "Recovery without stego"). Needs: stego, age and
# age-plugin-batchpass on PATH.
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

pass='recovery test passphrase'
printf '%s\n' "$pass" > pf
chmod 600 pf

mkdir -p data/sub
head -c 300000 /dev/urandom > data/sub/big.bin
printf 'ciao\n' > data/small.txt
(cd data && find . -type f -exec shasum -a 256 {} + | sort -k2) > want.sum

stego keygen -dir keys -passphrase-file pf > /dev/null
stego lock -k keys/stego.pub data > /dev/null
test -z "$(find data -type f ! -name '*.age')" || { echo "originals left"; exit 1; }

# The private key is a passphrase-protected age file.
AGE_PASSPHRASE="$pass" age -d -j batchpass -o identity.txt keys/stego.key
grep -q '^AGE-SECRET-KEY-PQ-1' identity.txt

mkdir out
for f in data/*.age; do
	age -d -i identity.txt "$f" | tar -x -C out
done
(cd out && find . -type f -exec shasum -a 256 {} + | sort -k2) > got.sum
diff want.sum got.sum
echo "recovery ok: $(wc -l < got.sum | tr -d ' ') file(s), $(age --version), $(tar --version | head -1)"
