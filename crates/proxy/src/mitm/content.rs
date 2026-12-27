use anyhow::{anyhow, bail};
use usque_gateway_core::config::{MitmModification, MitmModificationRule};
use usque_gateway_identity::MitmHeader;

pub(crate) fn has_body_rules(rules: &[MitmModificationRule]) -> bool {
    rules.iter().any(|rule| {
        matches!(
            rule.action,
            MitmModification::SetBody { .. }
                | MitmModification::SetBodyBytes { .. }
                | MitmModification::ReplaceText { .. }
                | MitmModification::ReplaceBytes { .. }
        )
    })
}

pub(crate) fn decode_body(
    headers: &mut Vec<MitmHeader>,
    body: &mut Vec<u8>,
) -> anyhow::Result<bool> {
    let Some(encoding) = headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-encoding"))
        .map(|header| header.value.trim().to_ascii_lowercase())
    else {
        return Ok(false);
    };
    if encoding.is_empty() || encoding == "identity" {
        return Ok(false);
    }
    let decoded = match encoding.as_str() {
        "gzip" | "x-gzip" => decode_gzip(body, super::http1::MAX_BODY)?,
        "deflate" => decode_deflate(body, super::http1::MAX_BODY)?,
        _ => bail!("unsupported Content-Encoding for body modification"),
    };
    headers.retain(|header| {
        !header.name.eq_ignore_ascii_case("content-encoding")
            && !header.name.eq_ignore_ascii_case("content-length")
            && !header.name.eq_ignore_ascii_case("content-md5")
            && !header.name.eq_ignore_ascii_case("digest")
    });
    let mut decoded = decoded;
    std::mem::swap(body, &mut decoded);
    Ok(true)
}

fn decode_gzip(input: &[u8], limit: usize) -> anyhow::Result<Vec<u8>> {
    if input.len() < 18 || input[..2] != [0x1f, 0x8b] || input[2] != 8 {
        bail!("invalid gzip header");
    }
    let flags = input[3];
    if flags & 0xe0 != 0 {
        bail!("invalid gzip flags");
    }
    let mut offset = 10;
    if flags & 4 != 0 {
        let length = read_le_u16(input, offset)? as usize;
        offset = offset
            .checked_add(2 + length)
            .filter(|end| *end <= input.len())
            .ok_or_else(|| anyhow!("truncated gzip extra field"))?;
    }
    for flag in [8_u8, 16_u8] {
        if flags & flag != 0 {
            let end = input[offset..]
                .iter()
                .position(|byte| *byte == 0)
                .map(|position| offset + position)
                .ok_or_else(|| anyhow!("truncated gzip string"))?;
            offset = end + 1;
        }
    }
    if flags & 2 != 0 {
        offset = offset
            .checked_add(2)
            .filter(|end| *end <= input.len())
            .ok_or_else(|| anyhow!("truncated gzip header CRC"))?;
    }
    if offset >= input.len() {
        bail!("truncated gzip payload");
    }
    let (decoded, consumed) = inflate(&input[offset..], limit)?;
    let trailer = offset + consumed;
    let expected_crc = read_le_u32(input, trailer)?;
    let expected_len = read_le_u32(input, trailer + 4)?;
    if trailer + 8 != input.len()
        || expected_len != decoded.len() as u32
        || crc32(&decoded) != expected_crc
    {
        bail!("gzip trailer validation failed");
    }
    Ok(decoded)
}

fn decode_deflate(input: &[u8], limit: usize) -> anyhow::Result<Vec<u8>> {
    if input.len() >= 6 && input[0] & 0x0f == 8 {
        let header = u16::from_be_bytes([input[0], input[1]]);
        if header.is_multiple_of(31) && input[1] & 0x20 == 0 {
            let (decoded, consumed) = inflate(&input[2..], limit)?;
            let trailer = 2 + consumed;
            let expected = read_be_u32(input, trailer)?;
            if trailer + 4 != input.len() || adler32(&decoded) != expected {
                bail!("zlib trailer validation failed");
            }
            return Ok(decoded);
        }
    }
    let (decoded, consumed) = inflate(input, limit)?;
    if consumed != input.len() {
        bail!("trailing bytes after raw deflate body");
    }
    Ok(decoded)
}

fn inflate(input: &[u8], limit: usize) -> anyhow::Result<(Vec<u8>, usize)> {
    let mut bits = Bits::new(input);
    let mut output = Vec::new();
    loop {
        let final_block = bits.read(1)? != 0;
        match bits.read(2)? {
            0 => inflate_stored(&mut bits, &mut output, limit)?,
            1 => {
                let (literal, distance) = fixed_tables()?;
                inflate_codes(&mut bits, &literal, &distance, &mut output, limit)?;
            }
            2 => {
                let (literal, distance) = dynamic_tables(&mut bits)?;
                inflate_codes(&mut bits, &literal, &distance, &mut output, limit)?;
            }
            _ => bail!("reserved deflate block type"),
        }
        if final_block {
            bits.align()?;
            return Ok((output, bits.consumed_bytes()));
        }
    }
}

fn inflate_stored(bits: &mut Bits<'_>, output: &mut Vec<u8>, limit: usize) -> anyhow::Result<()> {
    bits.align()?;
    let length = bits.read(16)? as usize;
    let complement = bits.read(16)? as u16;
    if (length as u16) != !complement {
        bail!("invalid stored deflate length");
    }
    if output
        .len()
        .checked_add(length)
        .is_none_or(|size| size > limit)
    {
        bail!("decoded HTTP body exceeds its configured bound");
    }
    for _ in 0..length {
        output.push(bits.read(8)? as u8);
    }
    Ok(())
}

fn fixed_tables() -> anyhow::Result<(Huffman, Huffman)> {
    let mut literal_lengths = vec![0_u8; 288];
    literal_lengths[..144].fill(8);
    literal_lengths[144..256].fill(9);
    literal_lengths[256..280].fill(7);
    literal_lengths[280..].fill(8);
    Ok((Huffman::new(&literal_lengths)?, Huffman::new(&[5; 32])?))
}

fn dynamic_tables(bits: &mut Bits<'_>) -> anyhow::Result<(Huffman, Huffman)> {
    let literal_count = bits.read(5)? as usize + 257;
    let distance_count = bits.read(5)? as usize + 1;
    let code_count = bits.read(4)? as usize + 4;
    if literal_count > 286 || distance_count > 32 {
        bail!("invalid dynamic deflate table counts");
    }
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut code_lengths = vec![0_u8; 19];
    for index in 0..code_count {
        code_lengths[ORDER[index]] = bits.read(3)? as u8;
    }
    let code_table = Huffman::new(&code_lengths)?;
    let total = literal_count + distance_count;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        match code_table.decode(bits)? {
            value @ 0..=15 => lengths.push(value as u8),
            16 => {
                let previous = *lengths
                    .last()
                    .ok_or_else(|| anyhow!("deflate repeat has no previous code"))?;
                let repeat = bits.read(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    bail!("deflate code-length repeat exceeds table");
                }
                lengths.extend(std::iter::repeat_n(previous, repeat));
            }
            17 => {
                let repeat = bits.read(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    bail!("deflate zero repeat exceeds table");
                }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            18 => {
                let repeat = bits.read(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    bail!("deflate long zero repeat exceeds table");
                }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            _ => bail!("invalid deflate code-length symbol"),
        }
    }
    let literal = Huffman::new(&lengths[..literal_count])?;
    let distance = Huffman::new(&lengths[literal_count..])?;
    Ok((literal, distance))
}

fn inflate_codes(
    bits: &mut Bits<'_>,
    literal: &Huffman,
    distance: &Huffman,
    output: &mut Vec<u8>,
    limit: usize,
) -> anyhow::Result<()> {
    const LENGTH_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LENGTH_EXTRA: [usize; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DISTANCE_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DISTANCE_EXTRA: [usize; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    loop {
        match literal.decode(bits)? {
            value @ 0..=255 => {
                if output.len() == limit {
                    bail!("decoded HTTP body exceeds its configured bound");
                }
                output.push(value as u8);
            }
            256 => return Ok(()),
            value @ 257..=285 => {
                let index = value as usize - 257;
                let length = LENGTH_BASE[index] + bits.read(LENGTH_EXTRA[index])? as usize;
                let distance_symbol = distance.decode(bits)? as usize;
                if distance_symbol >= DISTANCE_BASE.len() {
                    bail!("invalid deflate distance symbol");
                }
                let distance_value = DISTANCE_BASE[distance_symbol]
                    + bits.read(DISTANCE_EXTRA[distance_symbol])? as usize;
                if distance_value == 0 || distance_value > output.len() {
                    bail!("deflate back-reference exceeds output history");
                }
                if output
                    .len()
                    .checked_add(length)
                    .is_none_or(|size| size > limit)
                {
                    bail!("decoded HTTP body exceeds its configured bound");
                }
                for _ in 0..length {
                    let byte = output[output.len() - distance_value];
                    output.push(byte);
                }
            }
            _ => bail!("invalid deflate literal/length symbol"),
        }
    }
}

struct Huffman {
    max_bits: usize,
    table: Vec<Option<(u16, u8)>>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> anyhow::Result<Self> {
        let max_bits = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_bits == 0 || max_bits > 15 {
            bail!("empty or oversized deflate Huffman table");
        }
        let mut counts = vec![0_u16; max_bits + 1];
        for length in lengths {
            if *length as usize > max_bits {
                bail!("invalid Huffman code length");
            }
            if *length != 0 {
                counts[*length as usize] += 1;
            }
        }
        let mut available = 1_i32;
        for count in counts.iter().skip(1) {
            available = available * 2 - i32::from(*count);
            if available < 0 {
                bail!("oversubscribed deflate Huffman table");
            }
        }
        let mut next_code = vec![0_u16; max_bits + 1];
        let mut code = 0_u16;
        for bits in 1..=max_bits {
            code = (code + counts[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut table = vec![None; 1 << max_bits];
        for (symbol, length) in lengths.iter().copied().enumerate() {
            if length == 0 {
                continue;
            }
            let length = length as usize;
            let canonical = next_code[length];
            next_code[length] += 1;
            let reversed = canonical.reverse_bits() >> (16 - length);
            let step = 1 << length;
            let mut index = reversed as usize;
            while index < table.len() {
                if table[index].is_some() {
                    bail!("duplicate deflate Huffman code");
                }
                table[index] = Some((symbol as u16, length as u8));
                index += step;
            }
        }
        Ok(Self { max_bits, table })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> anyhow::Result<u16> {
        let index = bits.peek(self.max_bits)? as usize;
        let (symbol, length) =
            self.table[index].ok_or_else(|| anyhow!("invalid deflate Huffman code"))?;
        bits.consume(length as usize)?;
        Ok(symbol)
    }
}

struct Bits<'a> {
    input: &'a [u8],
    position: usize,
    buffer: u64,
    count: usize,
}

impl<'a> Bits<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            position: 0,
            buffer: 0,
            count: 0,
        }
    }

    fn fill(&mut self, needed: usize) {
        while self.count < needed && self.position < self.input.len() && self.count <= 56 {
            self.buffer |= (self.input[self.position] as u64) << self.count;
            self.position += 1;
            self.count += 8;
        }
    }

    fn peek(&mut self, count: usize) -> anyhow::Result<u64> {
        self.fill(count);
        if self.count == 0 && count != 0 {
            bail!("truncated deflate bitstream");
        }
        Ok(self.buffer & mask(count))
    }

    fn consume(&mut self, count: usize) -> anyhow::Result<()> {
        if self.count < count {
            bail!("truncated deflate Huffman code");
        }
        self.buffer >>= count;
        self.count -= count;
        Ok(())
    }

    fn read(&mut self, count: usize) -> anyhow::Result<u64> {
        let value = self.peek(count)?;
        if self.count < count {
            bail!("truncated deflate bitstream");
        }
        self.consume(count)?;
        Ok(value)
    }

    fn align(&mut self) -> anyhow::Result<()> {
        let remainder = self.count % 8;
        if remainder != 0 {
            self.consume(remainder)?;
        }
        Ok(())
    }

    fn consumed_bytes(&self) -> usize {
        self.position - self.count / 8
    }
}

fn mask(count: usize) -> u64 {
    if count == 64 {
        u64::MAX
    } else {
        (1_u64 << count) - 1
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1_u32;
    let mut b = 0_u32;
    for byte in data {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn read_le_u16(input: &[u8], offset: usize) -> anyhow::Result<u16> {
    Ok(u16::from_le_bytes(
        input
            .get(offset..offset + 2)
            .ok_or_else(|| anyhow!("truncated input"))?
            .try_into()?,
    ))
}
fn read_le_u32(input: &[u8], offset: usize) -> anyhow::Result<u32> {
    Ok(u32::from_le_bytes(
        input
            .get(offset..offset + 4)
            .ok_or_else(|| anyhow!("truncated input"))?
            .try_into()?,
    ))
}
fn read_be_u32(input: &[u8], offset: usize) -> anyhow::Result<u32> {
    Ok(u32::from_be_bytes(
        input
            .get(offset..offset + 4)
            .ok_or_else(|| anyhow!("truncated input"))?
            .try_into()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_zlib_with_fixed_huffman_and_checksum() {
        let zlib = [
            0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x06, 0x2c, 0x02, 0x15,
        ];
        assert_eq!(decode_deflate(&zlib, 1024).expect("zlib"), b"hello");
    }

    #[test]
    fn stored_deflate_and_output_limit_are_enforced() {
        let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 4, 0, 0xfb, 0xff];
        gzip.extend_from_slice(b"data");
        let length = 4_u32.to_le_bytes();
        gzip.extend_from_slice(&crc32(b"data").to_le_bytes());
        gzip.extend_from_slice(&length);
        assert_eq!(decode_gzip(&gzip, 4).expect("stored gzip"), b"data");
        assert!(decode_gzip(&gzip, 3).is_err());
        let mut corrupt = gzip;
        let last = corrupt.len() - 8;
        corrupt[last] ^= 1;
        assert!(decode_gzip(&corrupt, 4).is_err());
    }

    #[test]
    fn content_encoding_is_removed_only_after_valid_decode() {
        let mut headers = vec![MitmHeader {
            name: "Content-Encoding".to_owned(),
            value: "br".to_owned(),
        }];
        assert!(decode_body(&mut headers, &mut b"compressed".to_vec()).is_err());
        assert_eq!(headers.len(), 1);
    }
}
