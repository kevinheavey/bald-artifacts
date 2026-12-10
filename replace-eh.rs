use bald_binary_read::endian::{ByteOrder, Le};
use bald_eh_frame_read::{
    Entry, Format, Record,
    augmentation::{Cie, replacement_cie},
    entry_at,
};
use bald_elf_replace_elf::{Rela, u16_at, u32_at, u64_at};
use rustc_hash::FxHashMap;

const PCREL: u8 = 0x10;
const OMIT: u8 = 0xff;

/// An FDE's fields, as offsets in its section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fde {
    pub start: usize,
    pub end: usize,
    pub cie: usize,
    pub begin: usize,
    pub range: usize,
    pub encoding: u8,
    pub lsda: Option<(usize, u8)>,
}

/// Every CIE and FDE of a section, up to its terminator.
pub struct Frames {
    cies: FxHashMap<usize, (usize, Cie)>,
    pub fdes: Vec<Fde>,
    /// Where the records end: a terminator, or the section's end.
    pub end: usize,
}

fn uleb(data: &[u8], at: &mut usize) -> Option<u64> {
    bald_binary_read::leb128::read_uleb128(data, at).ok()
}

/// The size of a value of `encoding`, for fixed-width encodings.
fn width(encoding: u8) -> Option<usize> {
    match encoding & 0x0f {
        0x00 | 0x04 | 0x0c => Some(8),
        0x02 | 0x0a => Some(2),
        0x03 | 0x0b => Some(4),
        _ => None,
    }
}

fn skip_encoded(data: &[u8], at: &mut usize, encoding: u8) -> Option<()> {
    match encoding & 0x0f {
        0x01 | 0x09 => uleb(data, at).map(drop),
        _ => {
            *at = at.checked_add(width(encoding)?)?;
            (data.get(..*at).is_some()).then_some(())
        }
    }
}

/// The raw signed value of a fixed-width field.
fn read(data: &[u8], at: usize, encoding: u8) -> Option<i64> {
    Some(match encoding & 0x0f {
        0x02 => i64::from(u16_at(data, at)?),
        0x0a => i64::from(u16_at(data, at)? as i16),
        0x03 => i64::from(u32_at(data, at)?),
        0x0b => i64::from(u32_at(data, at)? as i32),
        0x00 | 0x04 | 0x0c => u64_at(data, at)? as i64,
        _ => return None,
    })
}

/// Decode a single length-checked record at its original section offset.
fn parse_fde(data: &[u8], at: usize, end: usize, cie_at: usize, cie: Cie) -> Result<Fde, &'static str> {
    let begin = at + 8;
    let w = width(cie.fde).ok_or("an FDE address encoding is not fixed-width")?;
    if end - begin < 2 * w {
        return Err("an FDE is shorter than its address and range fields");
    }
    let range = begin + w;
    let mut after = range + w;
    let mut lsda = None;
    if cie.augmented {
        let length = usize::try_from(uleb(&data[..end], &mut after).ok_or("eh_frame truncated")?)
            .map_err(|_| "an FDE augmentation length exceeds usize")?;
        if length > end - after {
            return Err("an FDE augmentation exceeds its record");
        }
        let aug_end = after + length;
        if let Some(encoding) = cie.lsda.filter(|&e| e != OMIT && length > 0) {
            let mut stop = after;
            skip_encoded(&data[..aug_end], &mut stop, encoding).ok_or("an FDE LSDA exceeds its augmentation")?;
            lsda = Some((after, encoding));
        }
    }
    Ok(Fde { start: at, end, cie: cie_at, begin, range, encoding: cie.fde, lsda })
}

/// The records of `data`, an `.eh_frame` section.
pub fn parse(data: &[u8]) -> Result<Frames, String> {
    let mut cies = FxHashMap::default();
    let mut last_cie_at = usize::MAX;
    let mut last_cie = Cie::default();
    // A debug image has half a million records: growing the list copied it
    // over and over.
    let mut fdes = Vec::with_capacity(data.len() / 16);
    let mut at = 0;
    while at + 4 <= data.len() {
        let entry = entry_at(data, at).ok_or("eh_frame truncated")?.map_err(|error| error.to_string())?;
        let Entry::Record(record) = entry else { break };
        if record.format() != Format::Dwarf32 {
            return Err("64-bit eh_frame records are not re-placed".into());
        }
        let end = record.end();
        if record.is_cie() {
            let cie = replacement_cie(record.bytes()).map_err(|_| "an unsupported CIE")?;
            cies.insert(at, (end, cie));
            (last_cie_at, last_cie) = (at, cie);
        } else {
            let cie_at = record.id_offset().checked_sub(record.id() as usize).ok_or("an FDE names no CIE")?;
            if cie_at != last_cie_at {
                last_cie = cies.get(&cie_at).ok_or("an FDE precedes its CIE")?.1;
                last_cie_at = cie_at;
            }
            fdes.push(parse_fde(data, at, end, cie_at, last_cie)?);
        }
        at = end;
    }
    Ok(Frames { cies, fdes, end: at })
}

/// Where the records of `data`, an `.eh_frame` section, end: at their
/// terminator, or with the section. Their lengths alone are read.
pub fn end(data: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at + 4 <= data.len() {
        match u32_at(data, at)? as usize {
            0 => return Some(at),
            length if length < 4 || length == 0xffff_ffff || length > data.len() - at - 4 => return None,
            length => at += 4 + length,
        }
    }
    (at == data.len()).then_some(at)
}

/// The FDE at `at` of `data`, an `.eh_frame` section, read with its CIE
/// alone: a patch of a large image looks at a handful of its records.
pub fn fde_at(data: &[u8], at: usize) -> Option<Fde> {
    let record_at = |offset| match entry_at(data, offset)?.ok()? {
        Entry::Record(record) => (record.format() == Format::Dwarf32).then_some(record),
        Entry::Terminator { .. } => None,
    };
    let fde: Record<'_> = record_at(at)?;
    let cie_at = fde.id_offset().checked_sub(fde.id() as usize)?;
    let cie = record_at(cie_at).filter(|cie| fde.is_fde() && cie.is_cie() && cie.end() <= at)?;
    parse_fde(data, at, fde.end(), cie_at, replacement_cie(cie.bytes()).ok()?).ok()
}

/// `frames`' section `data` loaded at `to` instead of `from`: every
/// PC-relative field adjusted so that it names what it did.
pub fn moved(data: &[u8], frames: &Frames, from: u64, to: u64) -> Option<Vec<u8>> {
    move_records(
        data,
        frames.cies.iter().filter_map(|(&start, (_, cie))| cie.personality.map(|(offset, enc)| (start + offset, enc))),
        &frames.fdes,
        from,
        to,
    )
}

fn move_records(
    data: &[u8],
    personalities: impl Iterator<Item = (usize, u8)>,
    fdes: &[Fde],
    from: u64,
    to: u64,
) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    let delta = from.wrapping_sub(to) as i64;
    let mut adjust = |at: usize, encoding: u8, lsda: bool| -> Option<()> {
        if encoding & 0x70 != PCREL {
            return Some(());
        }
        let tail = out.get_mut(at..)?;
        // A zero LSDA means the function has no exception table. For
        // other pointers unwinders differ on whether zero takes a base.
        let rebase = |value: i64| {
            let next = value.wrapping_add(delta);
            if value == 0 { (lsda || delta == 0).then_some(0) } else { (next != 0).then_some(next) }
        };
        match encoding & 0x0f {
            0x02 => {
                let word = tail.first_chunk_mut::<2>()?;
                *word = u16::try_from(rebase(i64::from(u16::from_le_bytes(*word)))?).ok()?.to_le_bytes();
            }
            0x0a => {
                let word = tail.first_chunk_mut::<2>()?;
                *word = i16::try_from(rebase(i64::from(i16::from_le_bytes(*word)))?).ok()?.to_le_bytes();
            }
            0x03 => {
                let word = tail.first_chunk_mut::<4>()?;
                *word = u32::try_from(rebase(i64::from(u32::from_le_bytes(*word)))?).ok()?.to_le_bytes();
            }
            0x0b => {
                let word = tail.first_chunk_mut::<4>()?;
                *word = i32::try_from(rebase(i64::from(i32::from_le_bytes(*word)))?).ok()?.to_le_bytes();
            }
            0x00 | 0x04 | 0x0c => {
                let word = tail.first_chunk_mut::<8>()?;
                *word = rebase(i64::from_le_bytes(*word))?.to_le_bytes();
            }
            _ => return None,
        }
        Some(())
    };
    for (at, encoding) in personalities {
        adjust(at, encoding, false)?;
    }
    for fde in fdes {
        adjust(fde.begin, fde.encoding, false)?;
        if let Some((at, encoding)) = fde.lsda {
            adjust(at, encoding, true)?;
        }
    }
    Some(out)
}

/// Empty an FDE's address range, so no unwinder takes it for its function.
pub fn empty(data: &mut [u8], fde: &Fde) -> Option<()> {
    let field = data.get_mut(fde.range..)?;
    match fde.encoding & 0x0f {
        0x02 | 0x0a => *field.first_chunk_mut::<2>()? = [0; 2],
        0x03 | 0x0b => *field.first_chunk_mut::<4>()? = [0; 4],
        0x00 | 0x04 | 0x0c => *field.first_chunk_mut::<8>()? = [0; 8],
        _ => return None,
    }
    Some(())
}

/// An FDE's initial location, the section loaded at `address`.
pub fn initial_location(data: &[u8], fde: &Fde, address: u64) -> Option<u64> {
    let value = read(data, fde.begin, fde.encoding)?;
    match fde.encoding & 0xf0 {
        PCREL => Some(address.checked_add(fde.begin as u64)?.wrapping_add_signed(value)),
        0 => Some(value as u64),
        _ => None,
    }
}

pub fn range_of(data: &[u8], fde: &Fde) -> Option<u64> {
    Some(read(data, fde.range, fde.encoding & 0x0f)? as u64)
}

/// A changed object's records, cut down to the live functions'.
pub struct Selected {
    pub bytes: Vec<u8>,
    /// The relocations of the kept records, at their new offsets.
    pub relocations: Vec<Rela>,
    /// The sections the kept FDEs describe and their LSDAs.
    pub functions: Vec<usize>,
    pub lsdas: Vec<usize>,
}

/// The records of an object's `.eh_frame` (`data`, relocated by
/// `relocations`) whose functions `section_of` says are live.
pub fn select(
    data: &[u8],
    relocations: &[Rela],
    section_of: &dyn Fn(&Rela) -> Option<usize>,
    live: &dyn Fn(usize) -> bool,
    pic: bool,
) -> Result<Selected, String> {
    use std::collections::hash_map::Entry;
    let frames = parse(data)?;
    // A relocation of type zero (`R_X86_64_NONE`) relocates nothing. A
    // field may have several, which apply in the table's order: RISC-V
    // gives a range as one label added and another subtracted.
    let mut sorted: Vec<&Rela> = relocations.iter().filter(|r| r.kind != 0).collect();
    sorted.sort_by_key(|r| r.offset);
    let mut placed_cies = FxHashMap::default();
    let place_cie = |cie, next| match placed_cies.entry(cie) {
        Entry::Occupied(entry) => CiePlacement::Placed(*entry.get()),
        Entry::Vacant(entry) => {
            entry.insert(next);
            CiePlacement::CopyThrough(frames.cies[&cie].0)
        }
    };
    select_fdes(data, &frames.fdes, &sorted, section_of, live, pic, place_cie)
}

enum CiePlacement {
    Placed(usize),
    CopyThrough(usize),
}

/// A DWARF32 FDE stores the distance from its ID field back to its CIE.
/// Copying CIEs on first use can increase that distance in the output.
fn cie_pointer(fde: usize, cie: usize) -> Option<u32> {
    u32::try_from(fde.checked_sub(cie)?).ok()?.checked_add(4)
}

fn select_fdes(
    data: &[u8],
    fdes: &[Fde],
    sorted: &[&Rela],
    section_of: &dyn Fn(&Rela) -> Option<usize>,
    live: &dyn Fn(usize) -> bool,
    pic: bool,
    mut place_cie: impl FnMut(usize, usize) -> CiePlacement,
) -> Result<Selected, String> {
    let within = |start: usize, end: usize| {
        let from = sorted.partition_point(|r| r.offset < start as u64);
        &sorted[from..from + sorted[from..].partition_point(|r| r.offset < end as u64)]
    };
    let mut selected =
        Selected { bytes: Vec::new(), relocations: Vec::new(), functions: Vec::new(), lsdas: Vec::new() };
    let copy = |selected: &mut Selected, start: usize, end: usize| -> usize {
        let at = selected.bytes.len();
        selected.bytes.extend_from_slice(&data[start..end]);
        let moved = |&&rela: &&Rela| Rela { offset: rela.offset - start as u64 + at as u64, ..rela };
        selected.relocations.extend(within(start, end).iter().map(moved));
        at
    };
    for fde in fdes {
        if pic && fde.encoding & 0x70 == 0 {
            return Err("absolute FDE conversion requires a full PIC layout".into());
        }
        // A full link keeps an FDE whose initial location is a constant;
        // nothing ties it to a function a patch places.
        let Some(rela) = within(fde.begin, fde.begin + 1).first() else {
            return Err("an FDE's initial location is not relocated".into());
        };
        let Some(function) = section_of(rela) else {
            continue; // an FDE of a discarded function
        };
        if !live(function) {
            continue;
        }
        let cie_at = match place_cie(fde.cie, selected.bytes.len()) {
            CiePlacement::Placed(at) => at,
            CiePlacement::CopyThrough(end) => copy(&mut selected, fde.cie, end),
        };
        let at = copy(&mut selected, fde.start, fde.end);
        let pointer = cie_pointer(at, cie_at).ok_or("a selected FDE cannot reach its CIE")?;
        Le::put_at::<u32>(&mut selected.bytes, at + 4, pointer);
        selected.functions.push(function);
        if let Some((lsda_at, _)) = fde.lsda
            && let Some(lsda) = within(lsda_at, lsda_at + 1).first().and_then(|r| section_of(r))
        {
            selected.lsdas.push(lsda);
        }
    }
    Ok(selected)
}

/// Append the nonempty FDEs to a header being rebuilt or updated. Both
/// callers discard the table if a record cannot be decoded.
pub fn append_header_entries(
    data: &[u8],
    frames: &Frames,
    frame_address: u64,
    table: &mut Vec<(u64, u64)>,
) -> Option<()> {
    for fde in &frames.fdes {
        if range_of(data, fde)? != 0 {
            let pc = initial_location(data, fde, frame_address)?;
            table.push((pc, frame_address.checked_add(fde.start as u64)?));
        }
    }
    Some(())
}

/// `.eh_frame_hdr` for `frames`, its section loaded at `frame_address`, the
/// header itself at `address`: every FDE with a non-empty range, sorted.
pub fn header(data: &[u8], frames: &Frames, frame_address: u64, address: u64) -> Option<Vec<u8>> {
    let mut table = Vec::new();
    append_header_entries(data, frames, frame_address, &mut table)?;
    rayon::slice::ParallelSliceMut::par_sort_unstable(table.as_mut_slice());
    encode_header(&table, frame_address, address)
}

fn encode_header(table: &[(u64, u64)], frame_address: u64, address: u64) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(12 + table.len() * 8);
    out.extend_from_slice(&[1, 0x1b, 0x03, 0x3b]);
    let pointer = frame_address.wrapping_sub(address.checked_add(4)?) as i64;
    out.extend_from_slice(&i32::try_from(pointer).ok()?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(table.len()).ok()?.to_le_bytes());
    for &(location, fde) in table {
        let location = i32::try_from(location.wrapping_sub(address) as i64).ok()?;
        let fde = i32::try_from(fde.wrapping_sub(address) as i64).ok()?;
        out.extend_from_slice(&location.to_le_bytes());
        out.extend_from_slice(&fde.to_le_bytes());
    }
    Some(out)
}

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod header_proofs;
