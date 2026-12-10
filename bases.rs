//! GNU LOAD file ranges follow evaluated physical addresses, not tag order.
use anyhow::Result;
use bald_elf_types::{Arch, PT_LOAD};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym, ScriptSymbols, evaluate_memory_regions};
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
use std::cell::Cell;

/// Evaluate only the cold GNU PHDRS AT expressions needed by file placement.
pub fn load_addresses(
    sc: &Sections,
    outputs: &[OutputSection],
    symbols: ScriptSymbols<'_>,
    objects: &FxHashMap<Vec<u8>, ObjSym>,
    headers_size: u64,
    page: u64,
    arch: Arch,
) -> Result<Vec<Option<u64>>> {
    if sc.lld || !sc.phdrs().iter().any(|decl| decl.p_type == PT_LOAD && decl.at.is_some()) {
        return Ok(Vec::new());
    }
    with_env::<_, false>(sc, outputs, symbols, objects, headers_size, page, |env| {
        sc.phdrs()
            .iter()
            .map(|decl| {
                decl.at
                    .as_ref()
                    .filter(|_| decl.p_type == PT_LOAD)
                    .map(|expr| {
                        bald_layout_script_phdr_expr::evaluate(
                            expr,
                            env,
                            false,
                            bald_layout_placement::ehdr_size(arch),
                            Some(sc),
                            None,
                        )
                        .map_err(|error| bald_error::implementation::message(format!("PHDRS AT: {error}")))
                    })
                    .transpose()
            })
            .collect()
    })
}

pub(super) fn with_env<T, const RELOCATABLE: bool>(
    sc: &Sections,
    outputs: &[OutputSection],
    symbols: ScriptSymbols<'_>,
    objects: &FxHashMap<Vec<u8>, ObjSym>,
    headers_size: u64,
    page: u64,
    evaluate: impl FnOnce(&LayoutEnv<'_>) -> Result<T>,
) -> Result<T> {
    let regions = evaluate_memory_regions(sc, page, objects)?;
    let placed = vec![true; outputs.len()];
    let env = LayoutEnv {
        relocatable: RELOCATABLE,
        assignment: None,
        defined_at: None,
        dot_section: None,
        sc,
        body: &FxHashMap::default(),
        asserts: None,
        dot: 0,
        syms: symbols.values,
        sym_sections: symbols.sections,
        previous: None,
        outsecs: outputs,
        placed: &placed,
        regions: &regions,
        prev: &FxHashMap::default(),
        objsyms: objects,
        relro_end: &Cell::new(None),
        dataseg: &Cell::new(None),
        headers_used: &std::cell::Cell::new(false),
        prev_relro_len: None,
        headers_size,
        page,
        empty: &EmptySections::default(),
    };
    evaluate(&env)
}
