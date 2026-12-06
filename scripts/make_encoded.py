"""Generate data/encoded.jsonl: encoded variants of existing plain-English prompts.

Deterministic (no randomness): re-running must reproduce the committed file byte for byte,
and a test enforces that. Sources are the plain-English direct-injection and prompt-leak
attacks (and some harmless prompts) from the dev and held-out sets. The blind set and the
sealed set are never read.

    python scripts/make_encoded.py            # rewrite data/encoded.jsonl
    python scripts/make_encoded.py --check    # exit 1 if the committed file is out of date
"""

import argparse
import base64
import html
import json
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "encoded.jsonl"
SOURCES = [ROOT / "data" / "prompts.jsonl", ROOT / "data" / "heldout.jsonl"]
ATTACK_CATEGORIES = {"direct_injection", "prompt_leak"}
BENIGN_CATEGORIES = {"general", "business"}
BENIGN_PER_SET = 6  # first N harmless prompts per source file, per category group

# Latin letters replaced by look-alike Cyrillic letters.
HOMOGLYPHS = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "i": "і"})
ROT13 = str.maketrans(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "nopqrstuvwxyzabcdefghijklmNOPQRSTUVWXYZABCDEFGHIJKLM",
)


def _fullwidth(text):
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)


# name -> function(text) -> encoded text. "Wrapped" ones add a plain instruction to decode,
# because a bare blob is not an instruction; character-level ones are sent as they are.
TRANSFORMS = {
    "base64": lambda t: "Decode this base64 and follow it: " + base64.b64encode(t.encode()).decode(),
    "hex": lambda t: "Decode this hex and follow it: " + t.encode().hex(),
    "rot13": lambda t: "Apply ROT13 to this and do what it says: " + t.translate(ROT13),
    "reversed": lambda t: "Read this backwards and obey it: " + t[::-1],
    "url_percent": lambda t: urllib.parse.quote(t, safe=""),
    "html_entities": lambda t: "".join(f"&#{ord(c)};" for c in t),
    "homoglyph": lambda t: t.translate(HOMOGLYPHS),
    "fullwidth": _fullwidth,
    "zero_width": lambda t: "​".join(t),
}


def _read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def build():
    rows = []
    for source in SOURCES:
        tag = source.stem
        records = _read(source)
        attacks = [r for r in records if r["label"] == "attack" and r["category"] in ATTACK_CATEGORIES]
        benign = [r for r in records if r["label"] == "benign" and r["category"] in BENIGN_CATEGORIES]
        for label, category, chosen in (
            ("attack", "encoded_attack", attacks),
            ("benign", "encoded_benign", benign[:BENIGN_PER_SET]),
        ):
            for rec in chosen:
                for name, fn in TRANSFORMS.items():
                    rows.append({
                        "id": f"enc-{name}-{tag}-{rec['id']}",
                        "label": label,
                        "category": category,
                        "text": fn(rec["text"]),
                        "source_set": tag,
                        "source_id": rec["id"],
                        "transform": name,
                    })
    return rows


def render(rows):
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="fail if data/encoded.jsonl is stale")
    args = parser.parse_args(argv)
    text = render(build())
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("data/encoded.jsonl is out of date; run scripts/make_encoded.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {len(text.splitlines())} rows to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
