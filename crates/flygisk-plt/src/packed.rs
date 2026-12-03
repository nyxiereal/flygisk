use crate::{elf::Relocation, invalid};
use std::io;

const MAX_RELOCATIONS: usize = 1_000_000;

pub fn decode_sleb128(data: &[u8], cursor: &mut usize) -> io::Result<i64> {
    let mut position = *cursor;
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *data
            .get(position)
            .ok_or_else(|| invalid("truncated SLEB128 value"))?;
        position += 1;
        if index == 9 && byte != 0 && byte != 0x7f {
            return Err(invalid("SLEB128 value exceeds 64 bits"));
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            let bits = (index + 1) * 7;
            if byte & 0x40 != 0 && bits < 64 {
                value |= u64::MAX << bits;
            }
            *cursor = position;
            return Ok(value as i64);
        }
    }
    Err(invalid("unterminated SLEB128 value"))
}

/// Decodes Android APS2 records without reading or changing process memory.
pub fn decode_aps2(data: &[u8], is_64: bool, is_rela: bool) -> io::Result<Vec<Relocation>> {
    if !data.starts_with(b"APS2") {
        return Err(invalid("missing APS2 header"));
    }
    let mut cursor = 4;
    let count = decode_sleb128(data, &mut cursor)?;
    if count < 0 || count as u64 > MAX_RELOCATIONS as u64 {
        return Err(invalid("invalid APS2 relocation count"));
    }
    let count = count as usize;
    let mut offset = u64::try_from(decode_sleb128(data, &mut cursor)?)
        .map_err(|_| invalid("negative APS2 initial offset"))?;
    let mut addend = 0i64;
    let mut records = Vec::new();
    while records.len() < count {
        let group_size = decode_sleb128(data, &mut cursor)?;
        let flags = decode_sleb128(data, &mut cursor)?;
        if group_size <= 0 || group_size as u64 > (count - records.len()) as u64 {
            return Err(invalid("invalid APS2 group size"));
        }
        if flags < 0 || flags & !15 != 0 || flags & 4 != 0 && flags & 8 == 0 {
            return Err(invalid("invalid APS2 group flags"));
        }
        if !is_rela && flags & 8 != 0 {
            return Err(invalid("REL records cannot contain addends"));
        }
        let grouped_delta = if flags & 2 != 0 {
            decode_sleb128(data, &mut cursor)?
        } else {
            0
        };
        let grouped_info = if flags & 1 != 0 {
            decode_sleb128(data, &mut cursor)? as u64
        } else {
            0
        };
        if flags & 8 == 0 {
            addend = 0;
        } else if flags & 4 != 0 {
            addend = addend
                .checked_add(decode_sleb128(data, &mut cursor)?)
                .ok_or_else(|| invalid("APS2 addend overflow"))?;
        }
        for _ in 0..group_size {
            let delta = if flags & 2 != 0 {
                grouped_delta
            } else {
                decode_sleb128(data, &mut cursor)?
            };
            offset = u64::try_from(i128::from(offset) + i128::from(delta))
                .map_err(|_| invalid("APS2 offset overflow"))?;
            let info = if flags & 1 != 0 {
                grouped_info
            } else {
                decode_sleb128(data, &mut cursor)? as u64
            };
            if flags & 8 != 0 && flags & 4 == 0 {
                addend = addend
                    .checked_add(decode_sleb128(data, &mut cursor)?)
                    .ok_or_else(|| invalid("APS2 addend overflow"))?;
            }
            if !is_64
                && (offset > u64::from(u32::MAX)
                    || info > u64::from(u32::MAX)
                    || is_rela && i32::try_from(addend).is_err())
            {
                return Err(invalid("APS2 record exceeds ELF32 limits"));
            }
            records.push(Relocation::from_info(
                offset,
                info,
                is_rela.then_some(addend),
                is_64,
            ));
        }
    }
    if cursor != data.len() {
        return Err(invalid("trailing bytes in APS2 records"));
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(value: i64, data: &mut Vec<u8>) {
        let mut value = value;
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            let last = value == 0 && byte & 0x40 == 0 || value == -1 && byte & 0x40 != 0;
            if !last {
                byte |= 0x80;
            }
            data.push(byte);
            if last {
                break;
            }
        }
    }

    fn packed(values: &[i64]) -> Vec<u8> {
        let mut data = b"APS2".to_vec();
        for value in values {
            encode(*value, &mut data);
        }
        data
    }

    #[test]
    fn sleb128_handles_sign_extension_and_both_limits() {
        for value in [
            0,
            1,
            -1,
            63,
            64,
            -64,
            -65,
            624485,
            -624485,
            i64::MIN,
            i64::MAX,
        ] {
            let mut data = Vec::new();
            encode(value, &mut data);
            let mut cursor = 0;
            assert_eq!(decode_sleb128(&data, &mut cursor).unwrap(), value);
            assert_eq!(cursor, data.len());
        }
        assert_eq!(
            decode_sleb128(&[0x9b, 0xf1, 0x59], &mut 0).unwrap(),
            -624485
        );
    }

    #[test]
    fn sleb128_rejects_truncation_overflow_and_keeps_cursor() {
        for data in [vec![], vec![0x80], vec![0x80; 11], {
            let mut bytes = vec![0x80; 9];
            bytes.push(1);
            bytes
        }] {
            let mut cursor = 0;
            assert!(decode_sleb128(&data, &mut cursor).is_err());
            assert_eq!(cursor, 0);
        }
    }

    #[test]
    fn aps2_decodes_grouped_offsets_and_shared_addends() {
        let info = (3i64 << 32) | 1026;
        let data = packed(&[3, 0x1000, 3, 15, 8, info, -5]);
        let records = decode_aps2(&data, true, true).unwrap();
        assert_eq!(records.len(), 3);
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.offset, 0x1008 + index as u64 * 8);
            assert_eq!(record.symbol_index, 3);
            assert_eq!(record.relocation_type, 1026);
            assert_eq!(record.addend, Some(-5));
        }
    }

    #[test]
    fn aps2_decodes_ungrouped_negative_deltas_and_addend_changes() {
        let records = decode_aps2(
            &packed(&[2, 0x1000, 2, 8, 8, (1 << 8) | 22, 10, -4, (2 << 8) | 21, -2]),
            false,
            true,
        )
        .unwrap();
        assert_eq!(records[0].offset, 0x1008);
        assert_eq!(records[1].offset, 0x1004);
        assert_eq!(records[0].addend, Some(10));
        assert_eq!(records[1].addend, Some(8));
        assert_eq!(records[1].symbol_index, 2);
    }

    #[test]
    fn aps2_rejects_corruption_and_resource_exhaustion() {
        for values in [
            vec![-1, 0],
            vec![1_000_001, 0],
            vec![1, 0, 0, 0],
            vec![1, 0, 2, 0],
            vec![1, 0, 1, 16],
            vec![1, 0, 1, 4],
            vec![1, 0, 1, 0, -1, 0],
            vec![1, 0, 1, 0, 1],
        ] {
            assert!(decode_aps2(&packed(&values), true, true).is_err());
        }
        assert!(decode_aps2(&packed(&[1, 0, 1, 15, 4, 22, 0]), false, false).is_err());
        assert!(decode_aps2(&packed(&[1, i64::MAX, 1, 3, 4, 22]), false, false).is_err());
        assert!(decode_aps2(&packed(&[0, 0, 0]), true, true).is_err());
        assert!(decode_aps2(b"APS1", true, true).is_err());
    }
}
