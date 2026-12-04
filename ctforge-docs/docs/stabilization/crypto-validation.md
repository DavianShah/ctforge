# Crypto Validation — v0.3.1

- Date: 2026-12-04
- Status: **synthetic fixtures only. No real, offline-solvable crypto challenge
  artifact was available locally.**

## What was tested (synthetic, deterministic)

From `crates/ctforge/src/analysis/text.rs` unit tests (known-answer):

| Feature | Input | Expected | Result |
|---|---|---|---|
| base64 detect+decode | `ZmxhZ3t0ZXN0aW5nfQ==` | `flag{testing}` | ok |
| hex decode | `666c61677b6865787d` | `flag{hex}` | ok |
| Caesar recovery | English shifted by 3 | `shift=23`, plaintext contains `the quick` | ok |
| Atbash | atbash of `flag{atbash}` | recovers `flag{atbash}` | ok |
| single-byte XOR | English ^ 0x42 | `key=0x42`, contains `secret flag` | ok |
| repeating-key XOR | English ^ `key` | contains `quick brown` | ok |
| hash format | 64-hex | SHA-256 hint | ok |
| cancellation | flag set | no candidates, warning | ok |

## Real-artifact attempt and why it is not a solve

The only crypto-shaped real artifact found (`chall.py`) implements a live
server challenge (LCG `Prophet` + AES, reads `FLAG` from the environment and
interacts over a socket). It is:

- **not solvable offline** from a static artifact, and
- **would require network interaction**, which CTFORGE does not do by default.

Running CTFORGE's text triage on `chall.py` (source code) yields no crypto
finding, correctly: the source is not an encoded/ciphered blob.

## Honest limitation

CTFORGE's crypto module was **not** validated against a real CTF crypto artifact
end to end. It is a deterministic *triage* tool (encoding/cipher detection and
candidate ranking), not a solver of live challenges. Its outputs are ranked
leads, not decrypted flags. Do not present it as a crypto solver.

Ground truth for the synthetic cases was established by construction (the test
encodes known plaintext and asserts recovery); no external writeup was used.
