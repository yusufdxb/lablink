#!/usr/bin/env bash
# Regenerate THIRD_PARTY_LICENSES.md for the current Cargo.lock.
# Needs: cargo-about (`cargo install --locked cargo-about --features cli`).
set -euo pipefail
cd "$(dirname "$0")/.."
out=THIRD_PARTY_LICENSES.md
fonts=$(cargo metadata --format-version 1 --locked | python3 -c '
import json,sys,os
m=json.load(sys.stdin)
p=[x for x in m["packages"] if x["name"]=="epaint_default_fonts"][0]
print(os.path.join(os.path.dirname(p["manifest_path"]),"fonts"))')
{
    cargo about generate --locked --workspace -c about.toml packaging/about/about.hbs
    echo "## Fonts embedded in lablink-gui"
    echo
    echo "The egui toolkit (crate epaint_default_fonts) embeds these fonts in the GUI binary."
    for f in "Ubuntu-Light (Ubuntu Font Licence 1.0):UFL.txt" \
             "Hack-Regular (MIT and Bitstream Vera licenses):Hack-Regular.txt" \
             "Noto Emoji (SIL Open Font License 1.1):OFL.txt" \
             "emoji-icon-font (MIT):emoji-icon-font-mit-license.txt"; do
        echo
        echo "### ${f%%:*}"
        echo
        echo '```text'
        cat "$fonts/${f##*:}"
        echo '```'
    done
    echo
    echo "<!-- Cargo.lock sha256: $(sha256sum Cargo.lock | cut -d' ' -f1) -->"
} > "$out"
# Upstream license files can contain CRLF and trailing spaces. Normalize only
# whitespace so generated notices remain reproducible and pass diff checks.
# cargo-about prints a text again for every difference in its indentation or
# line breaks: print each once, with all crates that use it. Texts with any
# other difference, such as the copyright line, stay separate.
python3 - "$out" <<'PY_NORMALIZE'
import re
import sys
from pathlib import Path
path = Path(sys.argv[1])
text = "\n".join(line.rstrip() for line in path.read_text().splitlines()) + "\n"
section = re.compile(r"^## ([^\n]+)\n\nUsed by:\n((?:- [^\n]+\n)+)\n```text\n(.*?)\n```\n\n?", re.S | re.M)
merged = {}
for name, crates, body in section.findall(text):
    entry = merged.setdefault((name, " ".join(body.split())), [[], body])
    entry[0] += crates.splitlines()
first = section.search(text).start()
rest = section.sub("", text[first:])
out = "".join(
    f"## {name}\n\nUsed by:\n" + "\n".join(sorted(crates)) + f"\n\n```text\n{body}\n```\n\n"
    for (name, _), (crates, body) in merged.items()
)
path.write_text(text[:first] + out + rest.lstrip("\n"))
PY_NORMALIZE
echo "wrote $out ($(wc -l < "$out") lines)"
