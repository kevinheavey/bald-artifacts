use anyhow::Result;
use bald_args_elf::{LinkArgs, UndefAction};
use bald_layout::{LayoutInputs, compute as compute_layout};
use bald_layout_types::Layout;
use bald_resolve_types::{Definition, Resolution};
const NAME: &[u8] = b"__ehdr_start";

#[inline]
pub fn compute<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    args: &LinkArgs<'_, '_>,
) -> Result<Layout<'link>> {
    if args.elf.linking.ld_lld
        || (!inputs.options.image.headerless
            && inputs.options.script.sections.is_none()
            && inputs.options.image.magic == bald_args_elf::Magic::Normal)
    {
        return compute_layout(diagnostics, cache, inputs, resolution, pre)
            .map_err(bald_error_core::Error::into_anyhow);
    }
    compute_optional(diagnostics, cache, inputs, resolution, pre, args)
}
#[cold]
fn compute_optional<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    args: &LinkArgs<'_, '_>,
) -> Result<Layout<'link>> {
    let candidate = (!args.elf.linking.ld_lld
        && (inputs.options.image.headerless
            || inputs.options.script.sections.is_some()
            || inputs.options.image.magic != bald_args_elf::Magic::Normal))
        .then(|| resolution.lookup_idx(NAME))
        .flatten()
        .filter(|id| matches!(resolution.globals[id.index()].def, Definition::LinkerDefined))
        .filter(|_| !bald_dso_selection_policy::required::explicit_header(args.elf));
    let layout =
        compute_layout(diagnostics, cache, inputs, resolution, pre).map_err(bald_error_core::Error::into_anyhow)?;
    let Some(id) = candidate.filter(|_| {
        inputs.options.image.headerless
            || bald_layout_types::loaded_header_address(
                layout.script.script_phdrs.as_deref(),
                &layout.image.segments,
                layout.target.arch.word_size(),
            )
            .is_none()
    }) else {
        return Ok(layout);
    };
    drop(layout);
    rebind_missing(diagnostics, inputs, resolution, id, args)?;
    compute_layout(diagnostics, cache, inputs, resolution, None).map_err(bald_error_core::Error::into_anyhow)
}
#[cold]
fn rebind_missing<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    id: bald_input_types::GlobalId,
    args: &LinkArgs<'_, '_>,
) -> Result<()> {
    resolution.globals[id.index()].def = Definition::WeakUndef;
    resolution.globals[id.index()].rank = bald_resolve_types::RANK_UNDEF;
    resolution.globals[id.index()].value = bald_input_types::SymbolValue::ZERO;
    let script_symbols = inputs.options.script.sections.map(|s| s.symbols()).unwrap_or_default();
    let classification = bald_resolve_bind_undefined::classify::<false>(
        &mut resolution.globals,
        &[id],
        bald_resolve_bind_undefined::Inputs {
            script_layout: inputs.options.script.sections,
            explicit_undefined: &|name| args.elf.dynamic.undefined.iter().any(|root| root.as_bytes() == name),
            script_symbols: &script_symbols,
            files: inputs.files,
            discarded: inputs.discarded,
            dsos: inputs.dsos,
            // BFD's unavailable optional header symbol is not an unresolved
            // shared-output import, though a real DSO can still provide it.
            shared: false,
            dynamic: args.elf.output_kind.is_shared() || args.elf.output_kind.is_pie() || !inputs.dsos.is_empty(),
            pic: args.elf.output_kind.is_shared() || args.elf.output_kind.is_pie(),
            relocatable: false,
            no_undefined: args.elf.linking.no_undefined,
            unresolved: args.elf.linking.unresolved,
            undef_action: args.elf.linking.undef_action,
            symbols: args.elf.linking.z_flags.symbols,
            phys_start_stop: false,
            standard_symbols: true,
        },
    );
    resolution.strong_dynamic_references.extend(classification.strong_dynamic_references);
    // Recheck this newly missing optional definition, without repeating warnings
    // already emitted for unrelated unresolved names during initial resolution.
    let undefined = std::mem::replace(&mut resolution.undefined, vec![id]);
    let tail = std::mem::replace(&mut resolution.undefined_tail, resolution.globals.len());
    let result = bald_resolve_run::diagnose_live_undefined(
        diagnostics,
        resolution,
        bald_resolve_run::UndefinedDiagnosticInputs {
            gc_sections: args.elf.layout.gc_sections,
            pic: args.elf.output_kind.is_pie(),
            relocatable: false,
            script: inputs.options.script.sections,
            discarded: inputs.discarded,
            files: inputs.files,
            unresolved: bald_args_elf::Unresolved::ReportAll,
            undef_action: match args.elf.linking.undef_action {
                UndefAction::ReportOnly => UndefAction::ReportOnly,
                UndefAction::Warn | UndefAction::Fail => UndefAction::Fail,
            },
            ignore_unresolved: &args.elf.linking.ignore_unresolved,
            // ELF finish checks explicit header requirements after the final layout.
            require_defined: &[],
            shared: false,
            no_undefined: args.elf.linking.no_undefined,
            ld_lld: false,
            debug: bald_layout_bin_names::DebugOutput::new(args.common.strip_debug, false, false)
                .with_gdb_only(args.common.strip_debug_gdb),
        },
    );
    resolution.undefined = undefined;
    resolution.undefined_tail = tail;
    if id.index() < tail && !resolution.undefined.contains(&id) {
        resolution.undefined.push(id);
    }
    // Bind real providers and diagnose using the input visibility first. Only
    // an unavailable automatic anchor is omitted from the rebuilt dynamic table.
    if result.is_ok() && matches!(resolution.globals[id.index()].def, Definition::WeakUndef) {
        resolution.globals[id.index()].visibility = 2;
    }
    result
}
