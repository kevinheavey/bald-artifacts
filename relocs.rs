use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_arch_dynamic::{r_abs64, r_copy, r_glob_dat, r_irelative, r_relative, r_tpoff64};
use bald_elf_incr_loader::capture::{CapturedSite, RelaIndex, RelaRun};
use bald_elf_types::{Arch, STT_SECTION};
use bald_error::InternalErrorExt as _;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_origins as origins;
use bald_input_types::{FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SymbolId};
use bald_layout_placement::{MERGE_SEC, legacy};
use bald_layout_types::GlobalSet;
use bald_output_dyn_records::context::{RelocationInfo, RelocationLayout};
use bald_resolve_types::Resolution;
use rayon::prelude::*;

pub fn write_iplt(out: &mut [u8], layout: RelocationLayout<'_, '_>, dynamic: RelocationInfo<'_>) -> Result<()> {
    // IRELATIVE follows JUMP_SLOT so resolvers can call the PLT.
    let Some(rela_plt_sec) = dynamic.rela_plt_sec else {
        return Ok(());
    };
    if layout.iplt_resolvers.is_empty() {
        return Ok(());
    }
    let Some(ifunc_sections) = layout.ifunc_sections else {
        return Ok(());
    };
    if ifunc_sections.in_rela_dyn || ifunc_sections.rela_iplt.is_some() {
        return Ok(());
    }
    let rela_plt = &layout.outsecs[rela_plt_sec];
    if rela_plt.is_nobits() {
        return Ok(());
    }
    let word_size = if layout.arch == Arch::Ppc64V1 { bald_elf_ppc64::V1_DESCRIPTOR } else { layout.arch.word_size() };
    let stride = layout.arch.reloc_entry_size();
    let igot = &layout.outsecs[ifunc_sections.igot];
    let mut offset = (rela_plt.offset
        + (dynamic.plt_symbol_count as u64 + dynamic.tlsdesc.map_or(0, |plan| plan.count)) * stride)
        .get() as usize;
    for (index, &resolver) in layout.iplt_resolvers.iter().enumerate() {
        let relocation = Rela {
            r_offset: igot.addr + index as u64 * word_size,
            r_info: r_irelative(layout.arch) as u64,
            r_addend: resolver as i64,
        };
        layout.put(out, &mut offset, relocation)?;
    }
    Ok(())
}

pub fn write_dynamic<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
) -> Result<()> {
    write_dynamic_impl::<false>(out, files, resolution, layout, dynamic)
}

/// A GNU script claim emits only its source inputs, without global GOT,
/// copy, TLS-descriptor or resolver-table records owned by the default pool.
#[cold]
pub fn write_dynamic_inputs<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
) -> Result<()> {
    write_dynamic_impl::<true>(out, files, resolution, layout, dynamic)
}

fn write_dynamic_impl<'link, const INPUT_ONLY: bool>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
) -> Result<()> {
    let Some(rela_dyn_sec) = dynamic.rela_dyn_sec else {
        // Only enabled CET needs a walk when RELR leaves no RELA section.
        if layout.cet.is_some() && layout.pie && dynamic.relr_dyn_sec.is_some() {
            let mut unused = 0;
            write_pie_relative::<Track, INPUT_ONLY>(out, files, resolution, layout, dynamic, &mut unused)?;
        }
        return Ok(());
    };
    let rela_dyn = &layout.outsecs[rela_dyn_sec];
    if rela_dyn.is_nobits() {
        return Ok(());
    }
    // DT_RELACOUNT reserves the relative prefix despite interleaved discovery.
    let stride = layout.arch.reloc_entry_size() as usize;
    let mut relative_offset = rela_dyn.offset.get() as usize;
    let mut symbolic_offset = rela_dyn.offset.get() as usize + dynamic.relacount as usize * stride;
    if !INPUT_ONLY {
        write_imports_and_ifuncs(out, resolution, layout, dynamic, &mut symbolic_offset)?;
        bald_output_dyn_records::tls::write(out, resolution, layout, dynamic, &mut symbolic_offset)?;
    }
    let auth = bald_aarch64_pauth_got::DynamicGot {
        got: layout.got,
        got_sec: layout.got_sec,
        files,
        global_flags: layout.global_flags,
        values: layout.values,
        iplt: layout.iplt,
        iplt_resolvers: layout.iplt_resolvers,
        got_addr: layout.got_addr,
        outsecs: layout.outsecs,
        placements: layout.placements,
        deletions: layout.deletions,
    };
    let auth_got_backed = dynamic.auth_relr && auth.file_backed();
    if !INPUT_ONLY {
        bald_aarch64_pauth_got::write_dynamic::<false>(resolution, auth, dynamic.dynsym_map, |r| {
            if auth_got_backed
                && r.rtype() == bald_aarch64_pauth::R_AARCH64_AUTH_RELATIVE
                && bald_aarch64_auth_relr::packable(r.r_offset, r.r_addend as u64)
            {
                return Ok(());
            }
            layout.put(out, &mut symbolic_offset, r)
        })?;
    }
    let (symbolic, irelative, tp_words) = if layout.pie {
        if layout.cet.is_some() {
            write_pie_relative::<Track, INPUT_ONLY>(out, files, resolution, layout, dynamic, &mut relative_offset)?
        } else {
            write_pie_relative::<Ignore, INPUT_ONLY>(out, files, resolution, layout, dynamic, &mut relative_offset)?
        }
    } else {
        let symbolic = collect_non_pie_symbolic(files, resolution, layout, dynamic)?;
        (symbolic, Vec::new(), Vec::new())
    };
    let prefix = (rela_dyn.offset.get(), dynamic.relacount, stride);
    bald_output_record_copy::coverage::check_end(prefix, relative_offset)?;
    for (address, global_index, kind, addend) in symbolic {
        let symbol = if global_index == u32::MAX - 1 {
            dynamic.unaligned_base.internal_context("missing load-bias dynamic symbol")?.get()
        } else if global_index == u32::MAX {
            0
        } else {
            let global = GlobalId::from_u32(global_index);
            dynamic
                .dynsym_map
                .get(global)
                .with_internal_context(|| {
                    let name = String::from_utf8_lossy(resolution.globals[global.index()].name());
                    format!("internal error: a dynamic relocation names `{name}`, not in .dynsym")
                })?
                .get()
        };
        let kind = unaligned_type(layout.arch, layout.lld, address, kind);
        let relocation = Rela { r_offset: address, r_info: ((symbol as u64) << 32) | kind as u64, r_addend: addend };
        layout.put(out, &mut symbolic_offset, relocation)?;
    }
    for (address, offset) in tp_words {
        let relocation = Rela { r_offset: address, r_info: r_tpoff64(layout.arch) as u64, r_addend: offset };
        layout.put(out, &mut symbolic_offset, relocation)?;
    }
    if let Some(sites) = layout.auth_data_sites {
        write_auth_data::<false>(out, files, resolution, layout, dynamic, sites, &mut symbolic_offset)?;
    }
    for (address, value) in irelative {
        let relocation = Rela {
            r_offset: address,
            r_info: if layout.arch == Arch::Ppc64V1 {
                bald_elf_ppc64::R_PPC64_IRELATIVE as u64
            } else {
                r_irelative(layout.arch) as u64
            },
            r_addend: value,
        };
        layout.put(out, &mut symbolic_offset, relocation)?;
    }
    if !INPUT_ONLY {
        write_ifunc_records(out, files, layout, dynamic.glob_dat, &mut symbolic_offset)?;
        bald_aarch64_pauth_got::write_dynamic::<true>(resolution, auth, dynamic.dynsym_map, |r| {
            layout.put(out, &mut symbolic_offset, r)
        })?;
    }
    if let Some(sites) = layout.auth_data_sites {
        write_auth_data::<true>(out, files, resolution, layout, dynamic, sites, &mut symbolic_offset)?;
    }
    Ok(())
}

fn write_imports_and_ifuncs(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    let mut emit = |global_index: bald_input_types::GlobalId, slot, addend| {
        layout.put(
            out,
            offset,
            Rela {
                r_offset: layout.got_addr + slot,
                r_info: ((dynamic.dynsym_map.index(global_index).get() as u64) << 32) | r_glob_dat(layout.arch) as u64,
                r_addend: addend,
            },
        )
    };
    for &global_index in dynamic.glob_dat {
        let entry = GotEntry::Addr(GotTarget::global(global_index));
        match layout.got.get(&entry) {
            Some(&slot) => emit(global_index, slot, 0)?,
            None if layout.got.addends.is_some()
                || layout.got.get(&GotEntry::AuthAddr(GotTarget::global(global_index))).is_some() => {}
            None => bail!(
                "internal error: no GOT slot for import {}",
                String::from_utf8_lossy(resolution.globals[global_index.index()].name())
            ),
        }
    }
    if layout.got.addends.is_some() {
        let imports = GlobalSet::from_slice(dynamic.glob_dat, resolution.globals.len());
        for &(entry, slot) in &layout.got.entries {
            if matches!(entry, GotEntry::AddrAt(..))
                && let Some((GotTarget::Global(global), addend)) = layout.got.address_entry(entry)
                && imports.contains(&global)
            {
                emit(global, slot, addend)?;
            }
        }
    }
    let copy =
        |r_offset, symbol: u64| Rela { r_offset, r_info: (symbol << 32) | r_copy(layout.arch) as u64, r_addend: 0 };
    for record in dynamic.copies.iter().filter(|record| !record.duplicate) {
        let symbol = dynamic.dynsym_map.index(record.global).get() as u64;
        layout.put(out, offset, copy(record.address, symbol))?;
    }
    // A slot whose largest object only aliases the copied names is copied
    for alias in dynamic.copy_aliases.iter().filter(|alias| alias.copy_record) {
        let address = dynamic.copies[alias.copy.index()].address;
        layout.put(out, offset, copy(address, alias.index.get().into()))?;
    }
    Ok(())
}

#[expect(clippy::wildcard_enum_match_arm)]
fn write_ifunc_records(
    out: &mut [u8],
    files: &[FileRef],
    layout: RelocationLayout<'_, '_>,
    imports: &[GlobalId],
    offset: &mut usize,
) -> Result<()> {
    // Follow allocation, including loader-backed outputs with no ordinary PLT.
    // A discarded JMPREL must not redirect its records into an unsized table.
    if !layout.iplt_resolvers.is_empty()
        && let Some(ifunc_sections) = layout.ifunc_sections.filter(|sections| sections.in_rela_dyn)
    {
        let igot = &layout.outsecs[ifunc_sections.igot];
        // An ELFv1 slot is a descriptor (`R_PPC64_JMP_IREL`).
        let word_size = match layout.arch {
            Arch::Ppc64V1 => bald_elf_ppc64::V1_DESCRIPTOR,
            _ => layout.arch.word_size(),
        };
        for (index, &resolver) in layout.iplt_resolvers.iter().enumerate() {
            layout.put(
                out,
                offset,
                Rela {
                    r_offset: igot.addr + index as u64 * word_size,
                    r_info: r_irelative(layout.arch) as u64,
                    r_addend: resolver as i64,
                },
            )?;
        }
    }
    if layout.arch == Arch::Ppc64V1 || layout.arch == Arch::Ppc32 && !layout.iplt.resolver_words.is_empty() {
        let loader = (layout.arch == Arch::Ppc32).then(|| GlobalSet::from_slice(imports, layout.global_flags.len()));
        for &(entry, offset_in_got) in &layout.got.entries {
            if let Some((target, 0)) = layout.got.address_entry(entry)
                && bald_reloc::ifunc_got_resolver(layout.arch, files, (layout.global_flags, layout.iplt), target)
                && !matches!(target, GotTarget::Global(id) if loader.as_ref().is_some_and(|set| set.contains(&id)))
            {
                let slot = layout.iplt.slots.get(&target).internal_context("missing local GOT IFUNC resolver")?;
                layout.put(
                    out,
                    offset,
                    Rela {
                        r_offset: layout.got_addr + offset_in_got,
                        r_info: if layout.arch == Arch::Ppc64V1 {
                            bald_elf_ppc64::R_PPC64_IRELATIVE as u64
                        } else {
                            r_irelative(layout.arch) as u64
                        },
                        r_addend: layout.iplt_resolvers[slot.index()] as i64,
                    },
                )?;
            }
        }
    }
    Ok(())
}

/// A symbolic dynamic record: place, global, record type and addend.
type Symbolic = (u64, u32, u32, i64);

/// An i386 IRELATIVE record: the place and the resolver address plus addend.
type Irelative = (u64, i64);

/// Dynamic loaders use bytewise stores for the GNU unaligned word types.
fn unaligned_type(arch: Arch, lld: bool, address: u64, kind: u32) -> u32 {
    if !lld && arch.is_ppc64() {
        if kind == bald_elf_ppc64::R_PPC64_ADDR32 && address & 3 != 0 {
            return 24;
        }
        if kind == bald_elf_ppc64::R_PPC64_ADDR16 && address & 1 != 0 {
            return 25;
        }
    }
    if lld || address.is_multiple_of(arch.word_size()) || kind != r_abs64(arch) {
        return kind;
    }
    match arch {
        Arch::Sparc64 => 54,                               // R_SPARC_UA64
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => 43, // R_PPC64_UADDR64
        Arch::Ppc32 => 24,                                 // R_PPC_UADDR32
        Arch::X86_64
        | Arch::Aarch64
        | Arch::Riscv64
        | Arch::X86
        | Arch::Riscv32
        | Arch::Sh4
        | Arch::Arm
        | Arch::S390x
        | Arch::LoongArch64
        | Arch::LoongArch32
        | Arch::M68k
        | Arch::Aarch64Be
        | Arch::ArmBe
        | Arch::Riscv64Be
        | Arch::Riscv32Be
        | Arch::Sh4Be => kind,
    }
}

/// The record type for an absolute site bound by the loader: the word
/// relocation, except that a SIZE relocation stays one (the loader stores
/// the definition's `st_size`), and so does an i386 PIE's R_386_PC32.
fn symbolic_type(arch: Arch, rtype: u32) -> u32 {
    if bald_reloc::loader_type_site(arch, rtype) { rtype } else { r_abs64(arch) }
}

/// One input file's discoveries, in its own site order: base-relative
/// records destined for the `.rela.dyn` prefix and symbolic references
/// written after it.
trait Capture {
    const ENABLED: bool;
    type Rows: Default + Send;
    fn add(rows: &mut Self::Rows, site: CapturedSite);
    fn publish(
        rows: &mut Self::Rows,
        session: &bald_relink_reuse::Session,
        generation: [u8; 16],
        path: &str,
        member: &str,
        run: RelaRun,
    );
}
struct Ignore;
impl Capture for Ignore {
    const ENABLED: bool = false;
    type Rows = ();
    fn add(_: &mut (), _: CapturedSite) {}
    fn publish(_: &mut (), _: &bald_relink_reuse::Session, _: [u8; 16], _: &str, _: &str, _: RelaRun) {}
}
struct Track;
impl Capture for Track {
    const ENABLED: bool = true;
    type Rows = Vec<CapturedSite>;
    fn add(rows: &mut Self::Rows, site: CapturedSite) {
        rows.push(site);
    }
    fn publish(
        rows: &mut Self::Rows,
        session: &bald_relink_reuse::Session,
        generation: [u8; 16],
        path: &str,
        member: &str,
        run: RelaRun,
    ) {
        let _ = run.record(session, generation, path, member, std::mem::take(rows));
    }
}
// The ordinary specialization's capture field is zero-sized, with no
// additional per-input allocation.
struct FileRelocations<C: Capture = Ignore> {
    relative: Vec<Rela>,
    cet: C::Rows,
    symbolic: Vec<Symbolic>,
    /// i386 R_386_IRELATIVE records for words naming an IFUNC.
    irelative: Vec<Irelative>,
    /// ppc64 TPREL64 records with no symbol ([`bald_reloc_scan::tp_word`]).
    tp_words: Vec<Irelative>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "per-file collection shares immutable link contexts and the one-time MTE index"
)]
fn pie_file_relocations<C: Capture, const TAGGED: bool>(
    file_index: usize,
    object: &FileRef,
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    relr_active: bool,
    tags: &bald_aarch64_memtag::relocations::Tags,
    files: &[FileRef],
) -> Result<FileRelocations<C>> {
    let sites = &layout.abs64_sites[file_index];
    let words = (dynamic.preemptible, layout.global_flags);
    // At most one record per site; reserving that bound once spares the
    // regrowth copies, and capacity never written is never faulted in.
    let mut found = FileRelocations {
        relative: Vec::with_capacity(if relr_active { 0 } else { sites.len() }),
        cet: C::Rows::default(),
        symbolic: Vec::new(),
        irelative: Vec::new(),
        tp_words: Vec::new(),
    };
    for &site in sites {
        let section_index = site.section().index();
        let placement = &layout.placements[file_index][section_index];
        if placement.out_sec == bald_layout_placement::EH_FRAME_SEC {
            let Some((output, eh)) = layout.eh else {
                continue;
            };
            let relocation = object.relas_for(section_index)?.at(site.relocation().index());
            let input = InputSectionId::new(FileId::from_usize_unchecked(file_index), site.section());
            let Some(offset) = eh.relocation_offset(input, relocation.r_offset) else {
                continue;
            };
            let target = InputSymbolId::new(input.file(), SymbolId::from_u32(relocation.sym()));
            let (global, kind, addend) = if let Some(global) =
                bald_reloc::symbolic_word_gidx(object, resolution, words, section_index, target, true)
            {
                (global.get(), r_abs64(layout.arch), relocation.r_addend)
            } else {
                (
                    u32::MAX,
                    r_relative(layout.arch),
                    layout.values[file_index][target.sym.index()].resolved_value().wrapping_add_signed(
                        bald_reloc::relaxed_addend(object, layout.deletions, target, relocation.r_addend),
                    ) as i64,
                )
            };
            found.symbolic.push((layout.outsecs[output].addr + offset, global, kind, addend));
            continue;
        }
        let output_section = &layout.outsecs[placement.out_sec.output_index()];
        let relas = object.relas_for(section_index)?;
        let relocation = &relas.at(site.relocation().index());
        let r_offset = layout
            .deletions
            .remap(InputSectionId::new(FileId::from_usize_unchecked(file_index), site.section()), relocation.r_offset);
        let r_offset = legacy::offset(object, section_index, output_section, r_offset, layout.lld)?;
        let address = output_section.addr + placement.offset + r_offset;
        let target = InputSymbolId::new(FileId::from_usize_unchecked(file_index), SymbolId::from_u32(relocation.sym()));
        if bald_reloc::base_relative_site(
            object,
            resolution,
            (layout.global_flags, Some(layout.iplt)),
            target,
            layout.arch,
            (relocation.rtype(), relocation.r_addend),
        ) {
            let symbol_id = target.sym;
            let symbol = &object.symbols[symbol_id.index()];
            let effective_section = object.sym_real_section(symbol_id.index());
            let value = if bald_reloc::got_address_site(layout.arch, relocation.rtype()) {
                let key = bald_reloc::got_target(object, resolution, target)?;
                (layout.got_addr + layout.got.offset_of(GotEntry::TpOff(key))?).wrapping_add_signed(relocation.r_addend)
            } else {
                match effective_section {
                    Some(section_index)
                        if symbol.sym_type() == STT_SECTION
                            && layout.placements[file_index][section_index.index()].out_sec == MERGE_SEC =>
                    {
                        let placement = &layout.placements[file_index][section_index.index()];
                        layout.merge[placement.merge_map().index()]
                            .map_addr(layout.outsecs, symbol.st_value.wrapping_add(relocation.r_addend as u64))
                            .map_err(|error| anyhow::anyhow!("{}: {error}", object.name))?
                    }
                    _ => {
                        let addend = bald_reloc::relaxed_addend(object, layout.deletions, target, relocation.r_addend);
                        layout.values[file_index][symbol_id.index()].resolved_value().wrapping_add_signed(addend)
                    }
                }
            };
            let rela = !relr_active
                || TAGGED && tags.size(files, resolution, target).is_some()
                || !bald_reloc::relr_word_site(layout.arch, relocation.rtype())
                || !bald_reloc::relr_input_packable(
                    output_section,
                    object.sections[section_index].sh_addralign,
                    r_offset | address,
                    layout.arch.word_size(),
                );
            if bald_elf_arch_dynamic::typed_relative_site(layout.arch, layout.lld, relocation.rtype()) {
                found.symbolic.push((address, u32::MAX - 1, relocation.rtype(), value as i64));
            } else if bald_reloc::unaligned_dynamic_word(layout.arch, layout.lld, address) {
                found.symbolic.push((
                    address,
                    u32::MAX - 1,
                    unaligned_type(layout.arch, false, 1, r_abs64(layout.arch)),
                    value as i64,
                ));
            } else {
                let row = if rela {
                    let index = RelaIndex(found.relative.len());
                    found.relative.push(Rela {
                        r_offset: address,
                        r_info: r_relative(layout.arch) as u64,
                        r_addend: value as i64,
                    });
                    Some(index)
                } else {
                    None
                };
                if C::ENABLED && relocation.rtype() == bald_elf_types::R_X86_64_64 {
                    C::add(
                        &mut found.cet,
                        CapturedSite {
                            section: site.section().index() as u32,
                            ordinal: site.relocation().index() as u32,
                            address,
                            row,
                        },
                    );
                }
            }
        } else if bald_reloc_scan::module_tls_word(layout.arch, relocation.rtype()) {
            let value = layout.values[file_index][relocation.sym() as usize]
                .resolved_value()
                .wrapping_add_signed(relocation.r_addend)
                .wrapping_sub(layout.tls_base);
            found.symbolic.push((address, u32::MAX, relocation.rtype(), value as i64));
        } else if let Some(global_index) =
            bald_reloc::symbolic_word_gidx(object, resolution, words, section_index, target, true)
        {
            found.symbolic.push((
                address,
                global_index.get(),
                symbolic_type(layout.arch, relocation.rtype()),
                relocation.r_addend,
            ));
        } else if bald_reloc_scan::tp_word(layout.arch, relocation.rtype()) {
            let value = layout.values[file_index][relocation.sym() as usize].resolved_value();
            let value = value.wrapping_add_signed(relocation.r_addend);
            found.tp_words.push((address, value.wrapping_sub(layout.tls_base) as i64));
        } else if (layout.arch.is_arm()
            || layout.arch.is_aarch64()
            || layout.arch.is_riscv()
            || layout.arch.is_ppc64()
            || matches!(layout.arch, Arch::X86 | Arch::X86_64 | Arch::Ppc64V1 | Arch::Ppc32 | Arch::Sparc64))
            && let Some(ifunc) =
                bald_reloc::irelative_site(object, resolution, (layout.global_flags, Some(layout.iplt)), target)
        {
            let resolver = match layout.iplt.slots.get(&ifunc) {
                Some(slot) => *layout.iplt_resolvers.get(slot.index()).internal_context("missing IFUNC resolver")?,
                None => layout.values[file_index][target.sym.index()].resolved_value(),
            };
            found.irelative.push((address, (resolver as i64).wrapping_add(relocation.r_addend)));
        }
    }
    Ok(found)
}

/// Write per-file record runs back to back from `offset`, in file order.
/// 64-bit records are self-contained, so disjoint runs are written in
/// parallel; 32-bit REL records also store addends into section bytes and
/// keep the serial writer.
fn put_relocation_runs<C: Capture>(
    out: &mut [u8],
    layout: RelocationLayout<'_, '_>,
    runs: &[FileRelocations<C>],
    offset: &mut usize,
) -> Result<()> {
    if layout.arch.is_32bit() {
        for relocation in runs.iter().flat_map(|run| &run.relative) {
            layout.put(out, offset, *relocation)?;
        }
        return Ok(());
    }
    const _: () = assert!(core::mem::size_of::<Rela>() == RelaRun::STRIDE);
    *offset = bald_output_record_copy::write_runs(
        out,
        *offset,
        runs.iter().map(|run| run.relative.as_slice()),
        layout.compare_reused && !layout.arch.big_endian(),
    )
    .internal_context("internal error: relative relocations overrun .rela.dyn")?;
    Ok(())
}

fn write_pie_relative<C: Capture, const INPUT_ONLY: bool>(
    out: &mut [u8],
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    relative_offset: &mut usize,
) -> Result<(Vec<Symbolic>, Vec<Irelative>, Vec<Irelative>)> {
    let relr_active = dynamic.relr_dyn_sec.is_some();
    let empty = bald_aarch64_memtag::relocations::Tags::default();
    let tags = dynamic.memtag.filter(|_| relr_active).unwrap_or(&empty);
    let mut runs = files
        .par_iter()
        .enumerate()
        .map(|(file_index, object)| {
            if tags.is_empty() {
                pie_file_relocations::<C, false>(
                    file_index,
                    object,
                    resolution,
                    layout,
                    dynamic,
                    relr_active,
                    tags,
                    files,
                )
            } else {
                pie_file_relocations::<C, true>(
                    file_index,
                    object,
                    resolution,
                    layout,
                    dynamic,
                    relr_active,
                    tags,
                    files,
                )
            }
        })
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    if dynamic.rela_dyn_sec.is_none()
        && runs.iter().any(|run| {
            !run.relative.is_empty()
                || !run.symbolic.is_empty()
                || !run.irelative.is_empty()
                || !run.tp_words.is_empty()
        })
    {
        bail!("internal error: loader records without a RELA section");
    }
    let start = *relative_offset;
    put_relocation_runs(out, layout, &runs, relative_offset)?;
    if C::ENABLED
        && let Some((session, generation, cache)) = layout.cet
    {
        cache.with_recorded_inputs(|notes| {
            let origins = origins::Origins::new(notes);
            let mut offset = start as u64;
            for (object, run) in files.iter().zip(&mut runs) {
                let Some(placed) = RelaRun::take(&mut offset, run.relative.len()) else {
                    return;
                };
                let (path, member) = object.origin.file_names(object.name);
                if let Some((path, member)) = origins.get(path, member.unwrap_or(""), object.data) {
                    C::publish(&mut run.cet, session, generation, path, member, placed);
                }
            }
        });
    }
    let irelative: Vec<Irelative> = runs.iter().flat_map(|run| run.irelative.iter().copied()).collect();
    let tp_words = runs.iter().flat_map(|run| run.tp_words.iter().copied());
    let tp_words: Vec<Irelative> = tp_words.collect();
    let symbolic = bald_parallel_write::par_flatten(runs.into_iter().map(|run| run.symbolic).collect());
    if INPUT_ONLY {
        return Ok((symbolic, irelative, tp_words));
    }
    // Local GOT slots holding base-relative addresses. Index imports once rather
    // than scanning the entire import list for each slot.
    let loader_slots = GlobalSet::from_slice(dynamic.glob_dat, resolution.globals.len());
    let relative_type = r_relative(layout.arch) as u64;
    for &(entry, got_offset) in &layout.got.entries {
        let Some((target, addend)) = layout.got.address_entry(entry) else {
            continue;
        };
        if addend == 0 && bald_reloc::ifunc_got_resolver(layout.arch, files, (layout.global_flags, layout.iplt), target)
        {
            continue;
        }
        let address = layout.got_addr + got_offset;
        let value = match target {
            GotTarget::Global(global_index) => {
                if loader_slots.contains(&global_index)
                    || layout.global_flags[global_index.index()] & bald_reloc_scan::GF_BASE_REL == 0
                {
                    continue;
                }
                resolution.globals[global_index.index()].value.resolved_value()
            }
            GotTarget::Local(file, symbol) => {
                let input_symbol = &files[file.index()].symbols[symbol.index()];
                if input_symbol.is_abs() || input_symbol.is_undef() {
                    continue;
                }
                layout.values[file.index()][symbol.index()].resolved_value()
            }
        };
        let packed = relr_active
            && !match target {
                GotTarget::Local(file, sym) => tags.size(files, resolution, InputSymbolId::new(file, sym)).is_some(),
                GotTarget::Global(global) => tags.global_size(files, resolution, global).is_some(),
            };
        if !packed {
            layout.put(
                out,
                relative_offset,
                Rela { r_offset: address, r_info: relative_type, r_addend: value.wrapping_add(addend as u64) as i64 },
            )?;
        }
    }
    Ok((symbolic, irelative, tp_words))
}

fn non_pie_file_symbolic(
    file_index: usize,
    object: &FileRef,
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
) -> Result<Vec<Symbolic>> {
    let mut symbolic = Vec::new();
    let words = (dynamic.preemptible, layout.global_flags);
    let fixed_ifunc64 = layout.arch == Arch::X86_64 && !layout.iplt.keys.is_empty();
    let fixed_ifunc_v1 = layout.arch == Arch::Ppc64V1 && !layout.iplt.keys.is_empty();
    for &site in &layout.abs64_sites[file_index] {
        let section_index = site.section().index();
        let placement = &layout.placements[file_index][section_index];
        let output_section = &layout.outsecs[placement.out_sec.output_index()];
        let relas = object.relas_for(section_index)?;
        let relocation = &relas.at(site.relocation().index());
        let target = InputSymbolId::new(FileId::from_usize_unchecked(file_index), SymbolId::from_u32(relocation.sym()));
        if (fixed_ifunc_v1 || fixed_ifunc64 && relocation.rtype() == bald_elf_types::R_X86_64_64)
            && relocation.r_addend == 0
            && let Some(ifunc) =
                bald_reloc::irelative_site(object, resolution, (layout.global_flags, Some(layout.iplt)), target)
        {
            let slot = layout.iplt.slots.get(&ifunc).internal_context("missing IFUNC word resolver")?;
            let offset = if fixed_ifunc64 {
                let offset = layout.deletions.remap(
                    InputSectionId::new(FileId::from_usize_unchecked(file_index), site.section()),
                    relocation.r_offset,
                );
                legacy::offset(object, section_index, output_section, offset, layout.lld)?
            } else {
                relocation.r_offset
            };
            symbolic.push((
                output_section.addr + placement.offset + offset,
                u32::MAX,
                if layout.arch == Arch::Ppc64V1 { bald_elf_ppc64::R_PPC64_IRELATIVE } else { r_irelative(layout.arch) },
                *layout.iplt_resolvers.get(slot.index()).internal_context("missing IFUNC word resolver")? as i64,
            ));
            continue;
        }
        let Some(global_index) = bald_reloc::symbolic_word_gidx(
            object,
            resolution,
            words,
            section_index,
            target,
            bald_reloc_scan::nopie_weak_words(layout.arch, layout.lld),
        ) else {
            continue;
        };
        if bald_reloc::base_relative_site(
            object,
            resolution,
            (layout.global_flags, Some(layout.iplt)),
            target,
            layout.arch,
            (relocation.rtype(), relocation.r_addend),
        ) {
            continue;
        }
        let r_offset = layout
            .deletions
            .remap(InputSectionId::new(FileId::from_usize_unchecked(file_index), site.section()), relocation.r_offset);
        let r_offset = legacy::offset(object, section_index, output_section, r_offset, layout.lld)?;
        symbolic.push((
            output_section.addr + placement.offset + r_offset,
            global_index.get(),
            symbolic_type(layout.arch, relocation.rtype()),
            relocation.r_addend,
        ));
    }
    Ok(symbolic)
}

fn collect_non_pie_symbolic(
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
) -> Result<Vec<Symbolic>> {
    let runs = files
        .par_iter()
        .enumerate()
        .map(|(file_index, object)| non_pie_file_symbolic(file_index, object, resolution, layout, dynamic))
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    Ok(bald_parallel_write::par_flatten(runs))
}

/// Copy layout's `.relr.dyn` entries into place.
pub fn write_relr(
    out: &mut [u8],
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    words: Option<&[u64]>,
) -> Result<()> {
    let Some(relr_sec) = dynamic.relr_dyn_sec else {
        return Ok(());
    };
    if layout.outsecs[relr_sec].is_nobits() {
        return Ok(());
    }
    let Some(words) = words else {
        bail!("internal error: layout did not encode .relr.dyn");
    };
    // Entries are machine words: four bytes in an ELFCLASS32 image.
    let size = layout.arch.word_size();
    let section = &layout.outsecs[relr_sec];
    let (need, have) = (words.len() as u64 * size, section.size);
    if need > have {
        bail!("internal error: .relr.dyn needs {need:#x} bytes but has {have:#x}");
    }
    // Layout only grows it: pad, as lld does, with words relocating nothing.
    let filler = std::iter::repeat_n(&1, ((have - need) / size) as usize);
    let (size, mut offset) = (size as usize, section.offset.get() as usize);
    for &word in words.iter().chain(filler) {
        out[offset..offset + size].copy_from_slice(&word.to_le_bytes()[..size]);
        offset += size;
    }
    Ok(())
}

/// Authentication records are outside the ordinary RELACOUNT prefix.
#[cold]
fn write_auth_data<'link, const IFUNCS: bool>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
    sites: &bald_layout_types::AuthDataSites,
    offset: &mut usize,
) -> Result<()> {
    let ifuncs = IFUNCS;
    bald_pauth_data::View {
        lld: layout.lld,
        ifuncs: (layout.iplt, layout.iplt_resolvers),
        binding: bald_pauth_data::Binding {
            files,
            resolution,
            global_flags: layout.global_flags,
            preemptible: dynamic.preemptible,
        },
        outsecs: layout.outsecs,
        placements: layout.placements,
        values: layout.values,
        merge: layout.merge,
        deletions: layout.deletions,
    }
    .visit(sites, |record| {
        if matches!(record.kind, bald_pauth_data::Kind::Ifunc(_)) != ifuncs || dynamic.auth_relr && record.packable() {
            return Ok(());
        }
        if let Some(relocation) = record.relocation(dynamic.dynsym_map)? {
            layout.put(out, offset, relocation)?;
        }
        Ok(())
    })
}
