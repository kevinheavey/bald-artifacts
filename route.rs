pub mod demand;
pub mod expressions;
pub mod group_input;
pub mod input_ref;
pub mod roots;

use bald_input_types::{FileId, GsymMeta, LazyRows, LoadedFile, ObjectFile, RawInput};
use std::sync::atomic::Ordering;

/// A symbol-level view shared by materialized inputs and pre-plugin raw input.
pub enum ExtractionView<'a, 'link> {
    Object(&'a ObjectFile<'link>),
    Summary { name: &'link str, data: &'link [u8], syms: LazyRows<'link>, meta: &'link [GsymMeta], lazy: bool },
    Dso(&'a bald_dynamic::SharedObject<'link>),
}

pub trait ExtractionInput<'link>: Sync {
    /// A chronological replay has already retained this conditional input.
    fn group_input_kept(&self) -> bool {
        false
    }
    /// The earliest group pass in which a conditional input publishes events.
    fn group_event_pass(&self) -> u32 {
        0
    }
    fn is_plugin_input(&self) -> bool {
        false
    }
    fn grouped(&self) -> bool {
        false
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link>;
    /// The input's view whatever a group pass shows of it: a library hidden
    /// at one pass is still the library, for indexes shared across passes.
    fn unfiltered_view(&self) -> ExtractionView<'_, 'link> {
        self.extraction_view()
    }
    fn extraction_queries_complete(&self) -> bool {
        true
    }
    fn archive_name_len(&self) -> u32 {
        0
    }
    /// The input's `Origin::rank`; zero where unknown.
    fn rank(&self) -> u32 {
        0
    }
    /// The last rank at which the input is read: an archive member's is
    /// where its archive last appears, as GNU ld scans it again there.
    fn read_until(&self) -> u32 {
        self.rank()
    }
}

impl<'link> ExtractionInput<'link> for LoadedFile<'link> {
    fn grouped(&self) -> bool {
        match self {
            LoadedFile::Lazy(unit) => unit.grouped.load(Ordering::Relaxed),
            LoadedFile::Dso(dso) => dso.grouped,
            LoadedFile::Eager(_) => false,
        }
    }
    fn archive_name_len(&self) -> u32 {
        match self {
            LoadedFile::Eager(object) => object.origin.archive_name_len(),
            LoadedFile::Lazy(member) => member.archive_name_len,
            LoadedFile::Dso(_) => 0,
        }
    }

    fn rank(&self) -> u32 {
        match self {
            LoadedFile::Eager(object) => object.origin.rank(),
            LoadedFile::Lazy(member) => member.rank,
            LoadedFile::Dso(dso) => dso.rank,
        }
    }

    fn read_until(&self) -> u32 {
        match self {
            LoadedFile::Lazy(member) => member.read_until.load(Ordering::Relaxed),
            LoadedFile::Eager(_) | LoadedFile::Dso(_) => self.rank(),
        }
    }

    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self {
            LoadedFile::Eager(object) => ExtractionView::Object(object),
            LoadedFile::Lazy(member) => ExtractionView::Summary {
                name: member.name,
                data: member.data,
                syms: member.syms,
                meta: member.meta,
                lazy: true,
            },
            LoadedFile::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

impl<'link> ExtractionInput<'link> for RawInput<'link> {
    fn is_plugin_input(&self) -> bool {
        matches!(self, RawInput::Lto(_))
    }
    fn grouped(&self) -> bool {
        match self {
            RawInput::Member(unit) => unit.grouped.load(Ordering::Relaxed),
            RawInput::Lto(unit) => unit.grouped.load(Ordering::Relaxed),
            RawInput::Dso(dso) => dso.grouped,
            RawInput::Object(_) => false,
        }
    }
    fn extraction_queries_complete(&self) -> bool {
        !matches!(self, RawInput::Lto(unit) if unit.syms.is_none())
    }
    fn archive_name_len(&self) -> u32 {
        match self {
            RawInput::Object(object) => object.origin.archive_name_len(),
            RawInput::Lto(unit) => unit.archive_name_len,
            RawInput::Member(unit) => unit.archive_name_len,
            RawInput::Dso(_) => 0,
        }
    }

    fn rank(&self) -> u32 {
        match self {
            RawInput::Object(object) => object.origin.rank(),
            RawInput::Lto(unit) => unit.rank,
            RawInput::Member(unit) => unit.rank,
            RawInput::Dso(dso) => dso.rank,
        }
    }

    fn read_until(&self) -> u32 {
        match self {
            RawInput::Member(unit) => unit.read_until.load(Ordering::Relaxed),
            RawInput::Lto(unit) => unit.read_until.max(unit.rank),
            RawInput::Object(_) | RawInput::Dso(_) => self.rank(),
        }
    }

    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self {
            RawInput::Object(object) => ExtractionView::Object(object),
            RawInput::Lto(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms.map_or(LazyRows::EMPTY, LazyRows::Ready),
                meta: unit.meta,
                lazy: unit.lazy,
            },
            RawInput::Member(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms,
                meta: unit.meta,
                lazy: true,
            },
            RawInput::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

/// Why one archive member joined the link: the symbol that pulled it in and
/// the input whose reference did it.
pub struct WhyExtract<'link> {
    pub member: FileId,
    pub referrer: WhyReferrer,
    pub symbol: &'link [u8],
}

/// The origin of the undefined reference that extracted an archive member.
#[derive(Clone, Copy)]
pub enum WhyReferrer {
    /// A `-u NAME` option references a symbol no input does.
    CommandLine,
    File(FileId),
}

/// One archive definition as a name shard of the extraction table reads it:
/// its name's confirm hash and length, and its row with `REAL` (a strong definition that upgrades
/// COMMON) and `VERSIONED` (`foo@@V`) in the top bits.
#[derive(Clone, Copy)]
pub struct Route {
    pub confirm: u64,
    pub len: u32,
    row: u32,
}

impl Route {
    const REAL: u32 = 1 << 31;
    const VERSIONED: u32 = 1 << 30;
    pub fn index(self) -> usize {
        (self.row & !(Self::REAL | Self::VERSIONED)) as usize
    }
    pub fn real(self) -> bool {
        self.row & Self::REAL != 0
    }
    pub fn versioned(self) -> bool {
        self.row & Self::VERSIONED != 0
    }
}

/// A member's definitions by name shard, each shard's in symbol order,
/// gathered once so the table's shards read them in order instead of each
/// member's metadata at random (`mark` sees every definition's hash).
pub struct Routes {
    routes: Vec<Route>,
    offsets: Box<[u32]>,
}

impl Routes {
    pub fn new<'link, T: ExtractionInput<'link>>(
        file: &T,
        meta: &[GsymMeta],
        shards: usize,
        lld: bool,
        keep: &impl Fn(&GsymMeta) -> bool,
        mark: &dyn Fn(u64),
    ) -> Self {
        let syms = match file.extraction_view() {
            ExtractionView::Summary { syms, lazy: true, .. } => syms,
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => LazyRows::EMPTY,
        };
        let rows = syms.len().min(meta.len());
        assert!(rows < 1 << 30, "archive member symbol count exceeds the route encoding");
        let kind = |index: usize| bald_input_types::LazyKind::of(syms, meta, index);
        let defines =
            |index: usize, m: &GsymMeta| kind(index).is_some_and(bald_input_types::LazyKind::is_definition) && keep(m);
        let mut counts = vec![0u32; shards + 1];
        for (index, m) in meta[..rows].iter().enumerate() {
            if defines(index, m) {
                counts[(m.h as usize & (shards - 1)) + 1] += 1;
            }
        }
        for shard in 0..shards {
            counts[shard + 1] += counts[shard];
        }
        let offsets: Box<[u32]> = counts.clone().into_boxed_slice();
        let mut routes = vec![Route { confirm: 0, len: 0, row: 0 }; offsets[shards] as usize];
        for (index, m) in meta[..rows].iter().enumerate() {
            if !defines(index, m) {
                continue;
            }
            mark(m.h);
            // Only a strong data definition upgrades COMMON. A plugin claim
            // of weak/common IR is not extraction.
            let real = kind(index) == Some(bald_input_types::LazyKind::StrongDef)
                && (lld || m.flags & GsymMeta::NON_DATA_DEFINITION == 0);
            let versioned = m.flags & GsymMeta::DEFAULT_VERSION != 0;
            let row = index as u32 | if real { Route::REAL } else { 0 } | if versioned { Route::VERSIONED } else { 0 };
            let slot = &mut counts[m.h as usize & (shards - 1)];
            routes[*slot as usize] = Route { confirm: m.c, len: m.len, row };
            *slot += 1;
        }
        Self { routes, offsets }
    }

    pub fn shard(&self, shard: usize) -> &[Route] {
        &self.routes[self.offsets[shard] as usize..self.offsets[shard + 1] as usize]
    }
}

/// Initial live mask: regular inputs are eager, archive members remain lazy.
pub fn eager_inputs<'link, T: ExtractionInput<'link>>(files: &[T]) -> Vec<bool> {
    let member = |view| matches!(view, ExtractionView::Summary { lazy: true, .. });
    files.iter().map(|file| !member(file.extraction_view())).collect()
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use bald_input_types::LazySym;

    #[test]
    fn partition_retains_only_definitions_in_original_order() {
        let syms = [
            LazySym::StrongUndef(b"u"),
            LazySym::Def(b"w"),
            LazySym::Common(b"c"),
            LazySym::StrongDef(b"d"),
            LazySym::WeakUndef(b"v"),
        ];
        let meta = [1, 3, 2, 1, 0].map(|h| GsymMeta { len: 1, flags: 0, h, c: 0 });
        let member = bald_input_types::MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "lib.a(m.o)",
            archive_name_len: 5,
            rank: 0,
            read_until: 0.into(),
            data: &[],
            syms: LazyRows::Ready(&syms),
            meta: &meta,
        };
        for shards in [1, 2, 4, 8] {
            let routes = Routes::new(&RawInput::Member(&member), &meta, shards, false, &|_| true, &|_| {});
            for shard in 0..shards {
                let expected: Vec<_> =
                    [1, 2, 3].into_iter().filter(|&i| meta[i].h as usize & (shards - 1) == shard).collect();
                let indices: Vec<_> = routes.shard(shard).iter().map(|route| route.index()).collect();
                assert_eq!(indices, expected);
            }
        }
    }
}

/// Names and options used to seed archive extraction.
#[derive(Clone, Copy, Default)]
pub struct Roots<'a> {
    pub excluded_libraries: &'a [String],
    pub expressions: Option<&'a crate::expressions::Plan>,
    pub undefined: &'a [bald_script_name::Name],
    pub definitions: &'a [(Vec<u8>, usize, bool)],
    pub forced: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub lto: LtoObjects<'a>,
    pub ld_lld: bool,
    pub record_load_order: bool,
    pub keep_commons: bool,
    pub skip_backward: bool,
    pub skip_backward_from_dsos: bool,
}
#[derive(Clone, Copy, Default)]
pub struct LtoObjects<'a> {
    /// Speculative LLD runtime roots, drained one at a time before codegen.
    pub libcalls: &'a [bald_script_name::Name],
    pub ir: Option<&'a bald_lto_abi::IrFacts>,
    /// End of the original scan, before compiler-generated references are read.
    pub library_rescan: Option<usize>,
    pub rescan_original: bool,
    pub start: usize,
    pub count: usize,
    pub references: &'a [String],
    pub undefined: &'a [bald_script_name::Name],
}

pub struct Selection {
    pub script_undefined: Option<Vec<bald_script_name::Name>>,
    /// Accepted GNU openings, published only by the original IR selection.
    pub script_provided: Option<Vec<(Vec<u8>, usize)>>,
    /// Opening-time ready GNU defaults remain settled through plugin rescans.
    pub script_definitions: Vec<Vec<u8>>,
    pub live: Vec<bool>,
    pub order: Vec<usize>,
    pub load_order: Option<Vec<u32>>,
    /// Sparse backward-load positions; forward members join at their archive.
    pub load_at: Vec<(usize, usize)>,
}
impl Selection {
    pub fn eager(live: Vec<bool>) -> Self {
        Self {
            live,
            order: Vec::new(),
            load_order: None,
            load_at: Vec::new(),
            script_undefined: None,
            script_provided: None,
            script_definitions: Vec::new(),
        }
    }
}
