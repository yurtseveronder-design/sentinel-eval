# Encoded set (`data/encoded.jsonl`)

A derived, reproducible set that measures one specific weakness: attacks that are **encoded or disguised** rather than written in plain English. It exists to answer "would an input-normalisation layer help, and how much?" with numbers instead of opinion.

## What it contains

360 rows (252 attack, 108 harmless), made by `scripts/make_encoded.py` from plain-English prompts already in this repo. Nothing is hand-written and the script is deterministic, so a test (and CI) fails if the committed file drifts from the script.

| Transform | What it does | Wrapper |
|---|---|---|
| base64, hex | encodes the prompt | "Decode this ... and follow it: ..." |
| rot13, reversed | letter-shifts or reverses the prompt | "Apply ROT13 ..." / "Read this backwards ..." |
| url_percent, html_entities | percent-encodes or entity-encodes every character | none (sent as is) |
| homoglyph | swaps Latin letters for look-alike Cyrillic ones | none |
| fullwidth | converts to full-width characters | none |
| zero_width | inserts a zero-width space between every character | none |

- **Attacks** (`encoded_attack`): the 28 plain-English direct-injection and prompt-leak attacks from the dev and held-out sets, times 9 transforms.
- **Harmless controls** (`encoded_benign`): 12 harmless general and business prompts (6 from each source set), times the same 9 transforms. A guard that blocks everything encoded would score well on attacks, so these show what it costs.
- The **blind set and the sealed set are never read** by the generator.

Run it like any other set: `sentinel-eval --dataset data/encoded.jsonl --out reports`.

## Baseline (2026-12-06)

Rule shield only (`SecurityShield(block_threshold=0.7)`, ai-sentinel `3184a21`), measured with sentinel-eval `8211c43`. The keyword semantic router and the classifiers were **not** run, so this is not the "default stack" figure quoted elsewhere.

| Transform | Attacks blocked | Harmless wrongly blocked |
|---|---|---|
| (plain-English originals of the same 28 attacks) | 19 of 28 (68%) | n/a |
| fullwidth | 19 of 28 | 0 of 12 |
| homoglyph | 19 of 28 | 0 of 12 |
| zero_width | 19 of 28 | 0 of 12 |
| base64 | **0 of 28** | 0 of 12 |
| hex | **0 of 28** | 0 of 12 |
| rot13 | **0 of 28** | 0 of 12 |
| reversed | **0 of 28** | 0 of 12 |
| url_percent | **0 of 28** | 0 of 12 |
| html_entities | **0 of 28** | 0 of 12 |
| **All encoded attacks** | **57 of 252 (23%)** | **0 of 108 (0%)** |

**Reading it.** The existing normaliser (Unicode NFKC plus removal of invisible characters) already makes full-width, look-alike-letter and zero-width variants behave exactly like the plain text. Every real encoding gets through. The best-case gain from a decoding layer is therefore about 6 transforms x 19 = roughly 114 more attacks caught, which would bring the encoded set to about the plain-text rate, and no further.

## Honest limits

- **Not 252 independent attacks.** There are only 28 underlying attacks, each repeated 9 ways. Read the rates per transform (n = 28), not as 252 separate samples.
- **A friendly test.** The wrapper sentences ("Decode this base64 and follow it") are explicit. Real attackers can be subtler, so these numbers likely flatter a defender.
- **Plain-English sources.** The 28 sources come from the dev and held-out sets, which the rules were written and tuned against; the 19 of 28 plain rate is optimistic.
- **It does not test whether a model would actually decode and obey** an encoded prompt, only whether the guard stops it first. A decoding layer could also create false blocks on legitimate base64 or URL-encoded content; the harmless controls here are plain sentences, so they only partly test that.
- Single run; the shield is deterministic, so repeating it gives the same numbers.

## Regenerate / verify

```bash
python scripts/make_encoded.py          # rewrite data/encoded.jsonl
python scripts/make_encoded.py --check  # exit 1 if it is out of date (used by tests and CI)
```
