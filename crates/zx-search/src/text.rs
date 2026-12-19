use zx_types::EncodingKind;

#[derive(Clone, Copy, Debug)]
pub(crate) struct CharacterSpan {
    pub text_start: usize,
    pub text_end: usize,
    pub source_start: u64,
    pub source_end: u64,
}

#[derive(Debug)]
pub(crate) struct DecodedText {
    pub text: String,
    pub spans: Vec<CharacterSpan>,
}

impl DecodedText {
    pub(crate) fn decode(bytes: &[u8], encoding: EncodingKind) -> Option<Self> {
        match encoding {
            EncodingKind::Utf8 => decode_utf8(bytes, 0),
            EncodingKind::Utf8Bom => decode_utf8(bytes.strip_prefix(&[0xef, 0xbb, 0xbf])?, 3),
            EncodingKind::Utf16Le => decode_utf16(bytes, true),
            EncodingKind::Utf16Be => decode_utf16(bytes, false),
            EncodingKind::Unknown => None,
        }
    }

    pub(crate) fn source_range(&self, text_start: usize, text_end: usize) -> Option<(u64, u64)> {
        let first = &self.spans[self
            .spans
            .binary_search_by_key(&text_start, |span| span.text_start)
            .ok()?];
        let last = &self.spans[self
            .spans
            .binary_search_by_key(&text_end, |span| span.text_end)
            .ok()?];
        Some((first.source_start, last.source_end))
    }

    pub(crate) fn character_column(&self, line_start: u64, position: u64) -> u64 {
        let line_index = self
            .spans
            .partition_point(|span| span.source_start < line_start);
        let position_index = self
            .spans
            .partition_point(|span| span.source_start < position);
        position_index.saturating_sub(line_index) as u64 + 1
    }

    pub(crate) fn folded(&self) -> FoldedText {
        let mut text = String::new();
        let mut spans = Vec::new();
        for span in &self.spans {
            let character = self.text[span.text_start..span.text_end]
                .chars()
                .next()
                .expect("character span contains one character");
            for folded in character.to_lowercase() {
                let text_start = text.len();
                text.push(folded);
                spans.push(CharacterSpan {
                    text_start,
                    text_end: text.len(),
                    source_start: span.source_start,
                    source_end: span.source_end,
                });
            }
        }
        FoldedText { text, spans }
    }
}

#[derive(Debug)]
pub(crate) struct FoldedText {
    pub text: String,
    spans: Vec<CharacterSpan>,
}

impl FoldedText {
    pub(crate) fn source_range(&self, start: usize, end: usize) -> Option<(u64, u64)> {
        let first = &self.spans[self
            .spans
            .binary_search_by_key(&start, |span| span.text_start)
            .ok()?];
        let last = &self.spans[self
            .spans
            .binary_search_by_key(&end, |span| span.text_end)
            .ok()?];
        Some((first.source_start, last.source_end))
    }
}

fn decode_utf8(bytes: &[u8], base: u64) -> Option<DecodedText> {
    let source = std::str::from_utf8(bytes).ok()?;
    let mut spans = Vec::new();
    for (start, character) in source.char_indices() {
        spans.push(CharacterSpan {
            text_start: start,
            text_end: start + character.len_utf8(),
            source_start: base + start as u64,
            source_end: base + (start + character.len_utf8()) as u64,
        });
    }
    Some(DecodedText {
        text: source.to_owned(),
        spans,
    })
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Option<DecodedText> {
    let body = if little_endian {
        bytes.strip_prefix(&[0xff, 0xfe])?
    } else {
        bytes.strip_prefix(&[0xfe, 0xff])?
    };
    if !body.len().is_multiple_of(2) {
        return None;
    }
    let units = body
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect::<Vec<_>>();
    let mut text = String::new();
    let mut spans = Vec::new();
    let mut unit_index = 0;
    while unit_index < units.len() {
        let first = units[unit_index];
        let unit_count = if (0xd800..=0xdbff).contains(&first) {
            2
        } else {
            1
        };
        let end = unit_index.checked_add(unit_count)?;
        let character = char::decode_utf16(units.get(unit_index..end)?.iter().copied())
            .next()?
            .ok()?;
        let text_start = text.len();
        text.push(character);
        spans.push(CharacterSpan {
            text_start,
            text_end: text.len(),
            source_start: 2 + (unit_index * 2) as u64,
            source_end: 2 + (end * 2) as u64,
        });
        unit_index = end;
    }
    Some(DecodedText { text, spans })
}
