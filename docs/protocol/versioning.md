# Versioning and compatibility

Four independent version domains exist:

- Engine release: SemVer for distributed crates/binaries.
- ZXWP protocol: explicit `major.minor` carried by every frame.
- `.zx` schema: major/minor in the manifest.
- Index encoding: independent codec version per artifact.

## Current ZXWP contract

The current codec requires an exact `PROTOCOL_VERSION` match before decoding or
encoding a canonical request/response. ZXWP 2.2 is the first protocol version
that includes bounded `BugSearch` request/response tags. A 2.2 client therefore
does not silently assume that a 2.1 runtime understands bug search, and a 2.1
runtime is not represented as feature-compatible with a 2.2 client.

The current v2 codec has no optional wire fields or negotiated required-feature
bits. Unknown operation/enum tags and trailing/extra data are rejected rather
than ignored or guessed. Additive protocol semantics therefore require a minor
version change today; incompatible framing or meaning requires a major change.

ZXWP 2.13 adds two additive wire changes: the explicit `replace_file` intent
byte on flat `Edit` operations (whole-file replacement is never implied by a
span), and the `AnalysisCompleteness` byte plus compiler/Layer-B coverage
counters on `BugSearch` reports. Because the codec has no optional fields, a
2.12 client and a 2.13 runtime are deliberately not compatible instead of
silently misparsing an edit or a report.

Future capability/feature negotiation may permit a bounded compatibility range,
but documentation and clients must not claim that behavior until the codec and
runtime implement and test it.

`.zx` metadata and index formats remain independent version domains. Compatible
metadata migration may write a new metadata generation, but metadata readers do
not modify project source during migration. Unknown incompatible metadata is
preserved/quarantined and rebuilt from source only when the existing recovery
rules say that is safe.

Compatibility testing should preserve canonical frame fixtures for every version
that ZX intentionally supports. CI must verify canonical re-encoding, explicit
rejection of unsupported protocol versions/tags, and migration/rebuild behavior
for persisted metadata separately from ZXWP compatibility.
