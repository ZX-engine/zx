# Text encoding contract

This document defines ZX's exact behavior for file encodings on every read,
search, edit, and mutation path. No conversion between encodings ever happens:
operations are byte-exact per this contract, or they are rejected.

## Classification (scan-time, `zx-fs::inspect_text`)

Scan inspects the first bytes of every candidate file once:

| Bytes | Classification |
|---|---|
| `EF BB BF` prefix + valid UTF-8 body | `Text` / `Utf8Bom` |
| `FF FE` prefix + valid UTF-16LE body (even byte count) | `Text` / `Utf16Le` |
| `FE FF` prefix + valid UTF-16BE body (even byte count) | `Text` / `Utf16Be` |
| Valid UTF-8 with ≤ 5% control characters (excluding `\n`, `\r`, `\t`) | `Text` / `Utf8` |
| Valid UTF-8 with more control characters | `Binary` / `Utf8` |
| Any other bytes containing a NUL within the first 8 KiB | `Binary` / `Unknown` |
| Any other bytes | `Regular` kind / `Unknown` encoding |

Consequences (all pinned by tests):

- BOM-less UTF-16 files start with unit bytes like `00 41` ⇒ NUL present ⇒
  classified `Binary`. BOM-less UTF-16 is deliberately **not** text-searched;
  agents see a `Binary` skip reason with no manual heuristic ever guessing.
- Malformed UTF-8 (invalid sequences) with no NUL and no BOM ⇒ `Regular` kind,
  `Unknown` encoding: never searched as text, never edited.

## Search

- Only `Text` records are searched. `Binary` files produce a `Binary` skip
  reason; `Regular`-kind files produce an `UnsupportedEncoding` skip reason.
- Supported records are decoded exactly (`Utf8`, `Utf8Bom`, `Utf16Le`,
  `Utf16Be`); decoding is lossless or the file is skipped, never substituted.
  There is no lossy conversion anywhere in ZX's user-file paths.
- Reported `start_byte`/`end_byte` are SOURCE byte offsets in the file,
  including the BOM width (`Utf8Bom` text offsets start at byte 3,
  UTF-16 at byte 2). Line/column numbers are decoded-text line numbers.
- Case folding (ASCII and Unicode) applies to the decoded characters only;
  source offsets never shift.
- Context bytes are always fetched from the exact file range (see
  `context_from_match`), preserving BOM, CRLF/LF, and every unchanged byte.

## Edit

- Only indexed records with encoding `Utf8`, `Utf8Bom`, `Utf16Le`, `Utf16Be`
  and unambiguous single hard links may be edited; everything else is rejected
  with `BinaryFile` or `UnsupportedEncoding` before any read.
- Edits are byte-level replacements in source file coordinates. Unreplaced
  bytes are copied verbatim: BOMs, CRLF/LF, `\r`-only endings, Arabic text,
  combining marks, emoji (including astral-plane characters via surrogate
  pairs in UTF-16), and leftover binary siblings are never transformed.
- A replacement that decodes differently from the indexed encoding (removing a
  BOM, changing UTF-16 to invalid UTF-16, corrupting UTF-8 within a character
  boundary) is rejected with `UnsupportedEncoding` and never written.
- Editing a file classified `Binary` or `Regular`/`Unknown` is rejected
  without modification.

## Create

- `create_file`/transaction `Create` requires `Text` classification on the
  NEW content; unsupported content is rejected with `UnsupportedEncoding`
  before any filesystem write.

## Transactions and deletion

- Delete/rename are content-agnostic except for the documented policy that the
  text-editing metadata gates apply (see `zx-edit` `validate_record`).
- All staging/undo artifacts preserve exact bytes; rollback restores byte-exact
  originals.

## Runtime guarantees per fixture class

1. UTF-8 without BOM: read/search/edit fully supported, byte-exact.
2. UTF-8 with BOM: BOM preserved; text offsets start after byte 3.
3. UTF-16LE with BOM: decoded search with source offsets +2; BOM preserved.
4. UTF-16BE with BOM: same as (3) with +2 big-endian offsets.
5. Arabic/emoji/combining: per-character spans, byte-exact preservation.
6. CRLF/LF/CR-mixed: line maps derived from actual endings; edits preserve
   every un-replaced ending byte.
7. Malformed sequences: `Regular`/`Unknown`; search skipped
   (`UnsupportedEncoding`); edit rejected (`UnsupportedEncoding`).
8. Binary content containing valid UTF-8 substrings: classified `Binary`
   (NUL or control-ratio); search skipped (`Binary`); edit rejected.
