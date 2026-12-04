//! Native ELF parser (ELF32/ELF64, both endiannesses).
//!
//! Reads the file into memory with a hard size cap so every access is
//! bounds-checked against a slice and no read can block on a pipe. Hostile or
//! truncated input yields [`AnalysisError`], never a panic.
//!
//! Scope (ADR-014): header, program headers, sections, dynamic tags, dynamic
//! symbols and relocations. No disassembly, no decompilation — those stay in
//! external tools.

use std::fs;
use std::path::Path;

use super::facts::{
    AnalysisError, ElfFacts, ImportFact, RelocationFact, Relro, SectionFact, SymbolFact,
};

/// Largest ELF we will load. Above this we refuse rather than exhaust memory.
pub const MAX_ELF_BYTES: u64 = 256 * 1024 * 1024;

const MAX_PHNUM: usize = 1024;
const MAX_SHNUM: usize = 4096;
/// Total dynamic symbols retained across *all* sections. Global, not per
/// section: overlapping sections could otherwise multiply this without bound.
const MAX_SYMBOLS: usize = 100_000;
/// Total relocations retained across all sections.
const MAX_RELOCS: usize = 50_000;
/// Total entries examined in the symbol and relocation loops combined. This
/// bounds work even when entries are skipped and never pushed (security review,
/// P1): a section may claim a size spanning the whole file.
const MAX_SCAN_ENTRIES: u64 = 500_000;
const MAX_NAME: usize = 4096;

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PF_X: u32 = 1;

const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;

const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_BIND_NOW: i64 = 24;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

/// Read and analyze an ELF file at `path`.
pub fn analyze_path(path: impl AsRef<Path>) -> Result<ElfFacts, AnalysisError> {
    let path = path.as_ref();
    let meta = fs::metadata(path).map_err(|e| AnalysisError::Io(e.to_string()))?;
    if meta.len() > MAX_ELF_BYTES {
        return Err(AnalysisError::Malformed(format!(
            "file is {} bytes, above the {} byte analysis ceiling",
            meta.len(),
            MAX_ELF_BYTES
        )));
    }
    let data = fs::read(path).map_err(|e| AnalysisError::Io(e.to_string()))?;
    analyze_bytes(&data)
}

/// `base + delta`, or a typed error on overflow. Every attacker-controlled
/// offset computation goes through this so a crafted header cannot wrap in a
/// debug build (security review, P2).
fn checked_off(base: u64, delta: u64) -> Result<u64, AnalysisError> {
    base.checked_add(delta)
        .ok_or_else(|| AnalysisError::Malformed("offset overflow".into()))
}

/// Bounds-checked little/big-endian reader over a byte slice.
struct Reader<'a> {
    data: &'a [u8],
    big: bool,
}

impl<'a> Reader<'a> {
    fn get(&self, offset: u64, len: usize) -> Result<&'a [u8], AnalysisError> {
        let start = usize::try_from(offset).map_err(|_| AnalysisError::Truncated {
            offset,
            needed: len as u64,
            len: self.data.len() as u64,
        })?;
        let end = start
            .checked_add(len)
            .ok_or(AnalysisError::Malformed("offset overflow".into()))?;
        self.data.get(start..end).ok_or(AnalysisError::Truncated {
            offset,
            needed: len as u64,
            len: self.data.len() as u64,
        })
    }

    fn u8(&self, offset: u64) -> Result<u8, AnalysisError> {
        Ok(self.get(offset, 1)?[0])
    }

    fn u16(&self, offset: u64) -> Result<u16, AnalysisError> {
        let b: [u8; 2] = self
            .get(offset, 2)?
            .try_into()
            .map_err(|_| AnalysisError::Malformed("u16 slice".into()))?;
        Ok(if self.big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    }

    fn u32(&self, offset: u64) -> Result<u32, AnalysisError> {
        let b: [u8; 4] = self
            .get(offset, 4)?
            .try_into()
            .map_err(|_| AnalysisError::Malformed("u32 slice".into()))?;
        Ok(if self.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }

    fn u64(&self, offset: u64) -> Result<u64, AnalysisError> {
        let b: [u8; 8] = self
            .get(offset, 8)?
            .try_into()
            .map_err(|_| AnalysisError::Malformed("u64 slice".into()))?;
        Ok(if self.big {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }

    /// Read a NUL-terminated string at `offset` within the strtab at `base`.
    fn cstr(&self, base: u64, index: u64) -> Result<String, AnalysisError> {
        let start = base
            .checked_add(index)
            .ok_or(AnalysisError::Malformed("string offset overflow".into()))?;
        let start = usize::try_from(start)
            .map_err(|_| AnalysisError::Malformed("string offset too large".into()))?;
        let rest = self.data.get(start..).unwrap_or(&[]);
        // Bound the scan: an unterminated string must not walk the whole file
        // once per symbol.
        let window = &rest[..rest.len().min(MAX_NAME)];
        let end = window.iter().position(|&b| b == 0).unwrap_or(window.len());
        let bytes = &window[..end];
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

#[derive(Debug, Clone, Copy)]
struct Header {
    bits: u8,
    big: bool,
    e_type: u16,
    machine: u16,
    entry: u64,
    phoff: u64,
    shoff: u64,
    phentsize: u16,
    phnum: u64,
    shentsize: u16,
    shnum: u64,
    shstrndx: u64,
}

#[derive(Debug, Clone, Copy)]
struct Section {
    name_idx: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

#[derive(Debug, Clone, Copy)]
struct Program {
    p_type: u32,
    flags: u32,
    offset: u64,
}

fn arch_name(machine: u16) -> &'static str {
    match machine {
        0x03 => "x86",
        0x3e => "x86-64",
        0x28 => "arm",
        0xb7 => "aarch64",
        0x08 => "mips",
        0x14 => "ppc",
        0x15 => "ppc64",
        0x32 => "riscv",
        0xf3 => "riscv64",
        _ => "unknown",
    }
}

fn symbol_kind(st_info: u8) -> &'static str {
    match st_info & 0xf {
        0 => "notype",
        1 => "object",
        2 => "func",
        3 => "section",
        4 => "file",
        5 => "common",
        6 => "tls",
        10 => "ifunc",
        _ => "other",
    }
}

/// Analyze ELF bytes already in memory.
pub fn analyze_bytes(data: &[u8]) -> Result<ElfFacts, AnalysisError> {
    if data.len() < 4 || &data[0..4] != b"\x7fELF" {
        return Err(AnalysisError::NotElf);
    }
    let header = parse_header(data)?;
    let r = Reader {
        data,
        big: header.big,
    };

    let mut warnings = Vec::new();

    // Program headers.
    let mut programs = Vec::new();
    if header.phnum > 0 {
        let entsize = header.phentsize as u64;
        let min = if header.bits == 64 { 56 } else { 32 };
        if entsize < min {
            return Err(AnalysisError::Malformed(format!(
                "program header entry size {entsize} < {min}"
            )));
        }
        let count = header.phnum.min(MAX_PHNUM as u64);
        if header.phnum > MAX_PHNUM as u64 {
            warnings.push(format!(
                "capped program headers at {MAX_PHNUM} (had {})",
                header.phnum
            ));
        }
        for i in 0..count {
            let base = checked_off(header.phoff, i.saturating_mul(entsize))?;
            programs.push(parse_program(&r, base, header.bits)?);
        }
    }

    // Sections.
    let mut sections = Vec::new();
    if header.shnum > 0 && header.shoff != 0 {
        let entsize = header.shentsize as u64;
        let min = if header.bits == 64 { 64 } else { 40 };
        if entsize < min {
            return Err(AnalysisError::Malformed(format!(
                "section header entry size {entsize} < {min}"
            )));
        }
        let count = header.shnum.min(MAX_SHNUM as u64);
        if header.shnum > MAX_SHNUM as u64 {
            warnings.push(format!(
                "capped sections at {MAX_SHNUM} (had {})",
                header.shnum
            ));
        }
        for i in 0..count {
            let base = checked_off(header.shoff, i.saturating_mul(entsize))?;
            sections.push(parse_section(&r, base, header.bits)?);
        }
    }

    // Section names via the section header string table.
    let shstr = sections
        .get(header.shstrndx as usize)
        .filter(|s| s.sh_type == SHT_STRTAB);
    let section_name = |s: &Section| -> String {
        shstr
            .and_then(|tab| r.cstr(tab.offset, s.name_idx as u64).ok())
            .unwrap_or_default()
    };

    // Dynamic tags: prefer the `.dynamic` section, else PT_DYNAMIC.
    let mut dynamic: Vec<(i64, u64)> = Vec::new();
    if let Some(sec) = sections
        .iter()
        // A `SHT_DYNAMIC` section carries its bytes directly (it is never
        // `SHT_NOBITS`), so the type check alone is sufficient.
        .find(|s| s.sh_type == SHT_DYNAMIC)
    {
        read_dynamic(&r, sec.offset, sec.size, header.bits, &mut dynamic)?;
    } else if let Some(ph) = programs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        // Size comes from the section-less segment: bounded by remaining file.
        read_dynamic(&r, ph.offset, data.len() as u64, header.bits, &mut dynamic)?;
    }

    let dynamic_has = |tag: i64| dynamic.iter().any(|(t, _)| *t == tag);
    let dynamic_val = |tag: i64| dynamic.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);

    let interpreter = programs
        .iter()
        .find(|p| p.p_type == PT_INTERP)
        .and_then(|p| {
            let at = usize::try_from(p.offset).ok()?;
            let rest = data.get(at..)?;
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            Some(String::from_utf8_lossy(&rest[..end.min(MAX_NAME)]).into_owned())
        })
        .filter(|s| !s.is_empty());

    // NX from PT_GNU_STACK; absent stack header means the kernel default
    // (executable stack) on older binaries, so report unknown.
    let nx = programs
        .iter()
        .find(|p| p.p_type == PT_GNU_STACK)
        .map(|p| p.flags & PF_X == 0);

    // RELRO: PT_GNU_RELRO plus a bind-now-style flag.
    let has_relro = programs.iter().any(|p| p.p_type == PT_GNU_RELRO);
    let bind_now = dynamic_has(DT_BIND_NOW)
        || dynamic_val(DT_FLAGS).is_some_and(|v| v & DF_BIND_NOW != 0)
        || dynamic_val(DT_FLAGS_1).is_some_and(|v| v & DF_1_NOW != 0);
    let relro = if !has_relro {
        if programs.is_empty() {
            Relro::Unknown
        } else {
            Relro::None
        }
    } else if bind_now {
        Relro::Full
    } else {
        Relro::Partial
    };

    // Dynamic symbols: imports (shndx 0) and exports (defined, typed).
    //
    // Both counters are global. Sections can overlap the same bytes, so a
    // per-section cap would let a small file allocate without bound.
    let mut imports: Vec<ImportFact> = Vec::new();
    let mut exports: Vec<SymbolFact> = Vec::new();
    let mut symbols_kept: usize = 0;
    let mut scan_budget: u64 = MAX_SCAN_ENTRIES;
    'symbols: for (idx, sec) in sections.iter().enumerate() {
        if sec.sh_type != SHT_DYNSYM {
            continue;
        }
        let Some(strtab) = sections.get(sec.link as usize) else {
            warnings.push(format!("section {idx} dynsym links to missing strtab"));
            continue;
        };
        let entsize = if sec.entsize > 0 {
            sec.entsize
        } else if header.bits == 64 {
            24
        } else {
            16
        };
        let remaining_keep = MAX_SYMBOLS.saturating_sub(symbols_kept) as u64;
        let count = (sec.size / entsize).min(remaining_keep).min(scan_budget);
        if sec.size / entsize > count {
            warnings.push(format!("capped dynamic symbols at {MAX_SYMBOLS}"));
        }
        for i in 0..count {
            if scan_budget == 0 || symbols_kept >= MAX_SYMBOLS {
                warnings.push(format!("capped dynamic symbols at {MAX_SYMBOLS}"));
                break 'symbols;
            }
            scan_budget -= 1;
            let base = checked_off(sec.offset, i.saturating_mul(entsize))?;
            let (name_idx, info, shndx, value, size) = match header.bits {
                64 => (
                    r.u32(base)?,
                    r.u8(base + 4)?,
                    r.u16(base + 6)?,
                    r.u64(base + 8)?,
                    r.u64(base + 16)?,
                ),
                _ => (
                    r.u32(base)?,
                    r.u8(base + 12)?,
                    r.u16(base + 14)?,
                    r.u32(base + 4)? as u64,
                    r.u32(base + 8)? as u64,
                ),
            };
            let name = r.cstr(strtab.offset, name_idx as u64)?;
            if name.is_empty() {
                continue;
            }
            if shndx == 0 {
                imports.push(ImportFact {
                    name,
                    kind: symbol_kind(info).to_string(),
                });
                symbols_kept += 1;
            } else {
                let stt = info & 0xf;
                if matches!(stt, STT_FUNC | STT_OBJECT | STT_GNU_IFUNC) {
                    exports.push(SymbolFact {
                        name,
                        address: value,
                        size,
                        kind: symbol_kind(info).to_string(),
                    });
                    symbols_kept += 1;
                }
            }
        }
    }
    imports.sort_by(|a, b| a.name.cmp(&b.name));
    imports.dedup_by(|a, b| a.name == b.name);
    exports.sort_by(|a, b| a.name.cmp(&b.name));

    // Relocations that name a symbol (PLT/GOT slots and data fixups).
    let mut relocations = Vec::new();
    'reloc: for sec in sections
        .iter()
        .filter(|s| s.sh_type == SHT_RELA || s.sh_type == SHT_REL)
    {
        if relocations.len() >= MAX_RELOCS || scan_budget == 0 {
            warnings.push(format!("capped relocations at {MAX_RELOCS}"));
            break;
        }
        let Some(symtab) = sections.get(sec.link as usize) else {
            continue;
        };
        let strtab = sections.get(symtab.link as usize);
        let rela = sec.sh_type == SHT_RELA;
        let entsize = if sec.entsize > 0 {
            sec.entsize
        } else {
            match (header.bits, rela) {
                (64, true) => 24,
                (64, false) => 16,
                (32, true) => 12,
                (32, false) => 8,
                _ => continue,
            }
        };
        let sym_entsize = if symtab.entsize > 0 {
            symtab.entsize
        } else if header.bits == 64 {
            24
        } else {
            16
        };
        // The per-section count is bounded by the shared scan budget; entries
        // that are skipped without being pushed still consume it, so a section
        // lying about its size cannot spin here.
        let count = (sec.size / entsize).min(scan_budget);
        for i in 0..count {
            if relocations.len() >= MAX_RELOCS || scan_budget == 0 {
                warnings.push(format!("capped relocations at {MAX_RELOCS}"));
                break 'reloc;
            }
            scan_budget -= 1;
            let base = checked_off(sec.offset, i.saturating_mul(entsize))?;
            let (offset, info) = match header.bits {
                64 => (r.u64(base)?, r.u64(base + 8)?),
                _ => (r.u32(base)? as u64, r.u32(base + 4)? as u64),
            };
            let (sym_idx, reloc_type) = if header.bits == 64 {
                (info >> 32, (info & 0xffff_ffff) as u32)
            } else {
                (info >> 8, (info & 0xff) as u32)
            };
            if sym_idx == 0 || relocations.len() >= MAX_RELOCS {
                continue;
            }
            let symbol = strtab.and_then(|st| {
                let at = checked_off(symtab.offset, sym_idx.checked_mul(sym_entsize)?).ok()?;
                let name_idx = r.u32(at).ok()?;
                r.cstr(st.offset, name_idx as u64)
                    .ok()
                    .filter(|s| !s.is_empty())
            });
            if symbol.is_none() {
                continue;
            }
            relocations.push(RelocationFact {
                symbol,
                offset,
                reloc_type,
            });
        }
    }
    relocations.sort_by_key(|r| r.offset);

    // Named sections of interest, plus the writable/executable map.
    let mut section_facts = Vec::new();
    let mut plt = None;
    let mut got = None;
    let mut got_plt = None;
    for sec in &sections {
        if sec.sh_type == SHT_NULL {
            // Section 0 is the undefined marker; it carries no name or content.
            continue;
        }
        let name = section_name(sec);
        if name.is_empty() {
            continue;
        }
        let fact = SectionFact {
            name: name.clone(),
            address: sec.addr,
            size: sec.size,
            writable: sec.flags & SHF_WRITE != 0,
            executable: sec.flags & SHF_EXECINSTR != 0,
        };
        match name.as_str() {
            ".plt" => plt = Some(fact.clone()),
            ".got" => got = Some(fact.clone()),
            ".got.plt" => got_plt = Some(fact.clone()),
            _ => {}
        }
        // Only keep allocated sections in the summary to stay bounded.
        if sec.flags & SHF_ALLOC != 0 && section_facts.len() < 64 {
            section_facts.push(fact);
        }
    }

    let canary = imports.iter().any(|i| i.name == "__stack_chk_fail");
    let fortify_imports: Vec<String> = imports
        .iter()
        .filter(|i| i.name.ends_with("_chk"))
        .map(|i| i.name.clone())
        .collect();

    let elf_type = match header.e_type {
        ET_EXEC => "exec",
        ET_DYN => "dyn",
        1 => "rel",
        4 => "core",
        other => {
            warnings.push(format!("unknown e_type {other}"));
            "unknown"
        }
    };

    Ok(ElfFacts {
        arch: arch_name(header.machine).to_string(),
        bits: header.bits,
        endian: if header.big { "big" } else { "little" }.to_string(),
        elf_type: elf_type.to_string(),
        entry: header.entry,
        pie: header.e_type == ET_DYN,
        nx,
        relro,
        canary,
        fortify_imports,
        statically_linked: programs.iter().all(|p| p.p_type != PT_INTERP)
            && !dynamic_has(DT_NEEDED)
            && !programs.is_empty(),
        interpreter,
        imports,
        exports,
        plt,
        got,
        got_plt,
        relocations,
        sections: section_facts,
        warnings,
    })
}

const SHT_NULL: u32 = 0;

fn parse_header(data: &[u8]) -> Result<Header, AnalysisError> {
    let r0 = Reader { data, big: false };
    let class = r0.u8(4)?;
    let endian = r0.u8(5)?;
    let big = match endian {
        1 => false,
        2 => true,
        other => return Err(AnalysisError::UnsupportedEndian(other)),
    };
    let bits = match class {
        1 => 32,
        2 => 64,
        other => return Err(AnalysisError::UnsupportedClass(other)),
    };
    let r = Reader { data, big };
    let (e_type, machine) = (r.u16(16)?, r.u16(18)?);
    let (entry, phoff, shoff, phentsize, phnum, shentsize, mut shnum, mut shstrndx) = if bits == 64
    {
        (
            r.u64(24)?,
            r.u64(32)?,
            r.u64(40)?,
            r.u16(54)?,
            r.u16(56)? as u64,
            r.u16(58)?,
            r.u16(60)? as u64,
            r.u16(62)? as u64,
        )
    } else {
        (
            r.u32(24)? as u64,
            r.u32(28)? as u64,
            r.u32(32)? as u64,
            r.u16(42)?,
            r.u16(44)? as u64,
            r.u16(46)?,
            r.u16(48)? as u64,
            r.u16(50)? as u64,
        )
    };

    // Extended numbering (ELF spec): a too-large entry count (`PN_XNUM` for
    // program headers, 0 for sections) or `SHN_XINDEX` moves the real value into
    // section header 0. Only read the on-disk byte in that field; supporting a
    // 16-bit `shnum` overflow exactly matches the format.
    let need_ext = phnum == 0xffff || shnum == 0 || shstrndx == 0xffff;
    if need_ext && shoff != 0 && shentsize != 0 {
        let base = shoff;
        let (real_shnum, real_phnum, real_shstrndx) = if bits == 64 {
            (
                r.u64(checked_off(base, 32)?)?,
                r.u32(checked_off(base, 44)?)? as u64,
                r.u32(checked_off(base, 40)?)? as u64,
            )
        } else {
            (
                r.u32(checked_off(base, 20)?)? as u64,
                r.u32(checked_off(base, 28)?)? as u64,
                r.u32(checked_off(base, 24)?)? as u64,
            )
        };
        if shnum == 0 {
            shnum = real_shnum;
        }
        let phnum = if phnum == 0xffff { real_phnum } else { phnum };
        if shstrndx == 0xffff {
            shstrndx = real_shstrndx;
        }
        return Ok(Header {
            bits,
            big,
            e_type,
            machine,
            entry,
            phoff,
            shoff,
            phentsize,
            phnum,
            shentsize,
            shnum,
            shstrndx,
        });
    }

    Ok(Header {
        bits,
        big,
        e_type,
        machine,
        entry,
        phoff,
        shoff,
        phentsize,
        phnum,
        shentsize,
        shnum,
        shstrndx,
    })
}

fn parse_program(r: &Reader<'_>, base: u64, bits: u8) -> Result<Program, AnalysisError> {
    if bits == 64 {
        Ok(Program {
            p_type: r.u32(base)?,
            flags: r.u32(base + 4)?,
            offset: r.u64(base + 8)?,
        })
    } else {
        Ok(Program {
            p_type: r.u32(base)?,
            flags: r.u32(base + 24)?,
            offset: r.u32(base + 4)? as u64,
        })
    }
}

fn parse_section(r: &Reader<'_>, base: u64, bits: u8) -> Result<Section, AnalysisError> {
    if bits == 64 {
        Ok(Section {
            name_idx: r.u32(base)?,
            sh_type: r.u32(base + 4)?,
            flags: r.u64(base + 8)?,
            addr: r.u64(base + 16)?,
            offset: r.u64(base + 24)?,
            size: r.u64(base + 32)?,
            link: r.u32(base + 40)?,
            entsize: r.u64(base + 56)?,
        })
    } else {
        Ok(Section {
            name_idx: r.u32(base)?,
            sh_type: r.u32(base + 4)?,
            flags: r.u32(base + 8)? as u64,
            addr: r.u32(base + 12)? as u64,
            offset: r.u32(base + 16)? as u64,
            size: r.u32(base + 20)? as u64,
            link: r.u32(base + 24)?,
            entsize: r.u32(base + 36)? as u64,
        })
    }
}

fn read_dynamic(
    r: &Reader<'_>,
    offset: u64,
    size: u64,
    bits: u8,
    out: &mut Vec<(i64, u64)>,
) -> Result<(), AnalysisError> {
    let entsize: u64 = if bits == 64 { 16 } else { 8 };
    let count = (size / entsize).min(4096);
    for i in 0..count {
        let base = checked_off(offset, i.saturating_mul(entsize))?;
        let (tag, val) = if bits == 64 {
            (r.u64(base)? as i64, r.u64(base + 8)?)
        } else {
            (r.u32(base)? as i32 as i64, r.u32(base + 4)? as u64)
        };
        if tag == DT_NULL {
            break;
        }
        out.push((tag, val));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf64() -> Vec<u8> {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        data[6] = 1;
        data[16] = 3; // ET_DYN
        data[18] = 0x3e; // x86-64
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        data
    }

    #[test]
    fn minimal_elf64_parses_without_panicking() {
        let facts = analyze_bytes(&synthetic_elf64()).unwrap();
        assert_eq!(facts.bits, 64);
        assert_eq!(facts.arch, "x86-64");
        assert_eq!(facts.endian, "little");
        assert_eq!(facts.elf_type, "dyn");
        assert!(facts.pie);
        assert!(facts.nx.is_none(), "no PT_GNU_STACK header => unknown NX");
        assert_eq!(facts.relro, Relro::Unknown);
        assert!(!facts.canary);
    }

    #[test]
    fn non_elf_is_typed_error() {
        assert_eq!(analyze_bytes(b"MZ\x90\x00"), Err(AnalysisError::NotElf));
    }

    #[test]
    fn truncated_header_is_typed_error() {
        let mut d = synthetic_elf64();
        d.truncate(20);
        assert!(matches!(
            analyze_bytes(&d),
            Err(AnalysisError::Truncated { .. })
        ));
    }

    #[test]
    fn invalid_class_and_endian_are_typed() {
        let mut d = synthetic_elf64();
        d[4] = 9;
        assert_eq!(analyze_bytes(&d), Err(AnalysisError::UnsupportedClass(9)));
        let mut e = synthetic_elf64();
        e[5] = 7;
        assert_eq!(analyze_bytes(&e), Err(AnalysisError::UnsupportedEndian(7)));
    }

    #[test]
    fn lying_counts_never_panic() {
        // Claim 65535 program headers with no section table: must error, not UB.
        let mut d = synthetic_elf64();
        d[32..40].copy_from_slice(&64u64.to_le_bytes());
        d[54..56].copy_from_slice(&56u16.to_le_bytes());
        d[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
        let result = analyze_bytes(&d);
        assert!(result.is_err() || !result.unwrap().warnings.is_empty());
    }

    #[test]
    fn every_truncation_point_errors_cleanly() {
        let full = synthetic_elf64();
        for cut in 0..full.len() {
            let _ = analyze_bytes(&full[..cut]);
        }
    }

    /// A hand-built ELF32 big-endian file must parse with the right class,
    /// endianness and machine — the field widths differ from ELF64.
    #[test]
    fn elf32_big_endian_header_parses() {
        let mut d = Vec::new();
        d.extend_from_slice(b"\x7fELF");
        d.extend_from_slice(&[1, 2, 1, 0]);
        d.extend_from_slice(&[0u8; 8]);
        // e_type=2, e_machine=8 (MIPS), e_version=1, e_entry, e_phoff=0,
        // e_shoff=52, e_flags=0, e_ehsize=52, e_phentsize=0, e_phnum=0,
        // e_shentsize=40, e_shnum=1, e_shstrndx=0
        d.extend_from_slice(&2u16.to_be_bytes());
        d.extend_from_slice(&8u16.to_be_bytes());
        d.extend_from_slice(&1u32.to_be_bytes());
        d.extend_from_slice(&0x400000u32.to_be_bytes());
        d.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&52u32.to_be_bytes());
        d.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&52u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&40u16.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&[0u8; 40]); // null section

        let facts = analyze_bytes(&d).unwrap();
        assert_eq!(facts.bits, 32);
        assert_eq!(facts.endian, "big");
        assert_eq!(facts.arch, "mips");
        assert_eq!(facts.elf_type, "exec");
        assert!(!facts.pie);
    }

    /// Build an ELF whose section table has `nsec` entries, `ndyn` of them
    /// `SHT_DYNSYM` sections that all claim a multi-megabyte size over an
    /// overlapping payload. Global budgets must keep this small and fast.
    fn crafted_many_dynsym(nsec: u16, ndyn: u16) -> Vec<u8> {
        let shoff = 0x1000u64;
        let shentsize = 64u64;
        let mut v = vec![0u8; 3_000_000];
        v[0..4].copy_from_slice(b"\x7fELF");
        v[4] = 2;
        v[5] = 1;
        v[6] = 1;
        v[16] = 3;
        v[18] = 0x3e;
        v[40..48].copy_from_slice(&shoff.to_le_bytes());
        v[58..60].copy_from_slice(&(shentsize as u16).to_le_bytes());
        v[60..62].copy_from_slice(&nsec.to_le_bytes());
        v[0x100] = b'a';
        v[0x101] = b'a';
        v[0x102] = 0;
        let s0 = shoff as usize;
        v[s0 + 24..s0 + 32].copy_from_slice(&0x100u64.to_le_bytes());
        v[s0 + 32..s0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        let s1 = s0 + 64;
        v[s1 + 4..s1 + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        v[s1 + 24..s1 + 32].copy_from_slice(&0x100u64.to_le_bytes());
        v[s1 + 32..s1 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        for k in 2..(2 + ndyn as usize) {
            let st = s0 + k * 64;
            v[st + 4..st + 8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
            v[st + 40..st + 44].copy_from_slice(&1u32.to_le_bytes());
            v[st + 24..st + 32].copy_from_slice(&0x200u64.to_le_bytes());
            v[st + 32..st + 40].copy_from_slice(&2_900_000u64.to_le_bytes());
            v[st + 56..st + 64].copy_from_slice(&24u64.to_le_bytes());
            let e = 0x200 + (k - 2) * 24;
            v[e + 6..e + 8].copy_from_slice(&1u16.to_le_bytes());
        }
        v
    }

    /// Regression: overlapping sections each claiming a huge symbol table must
    /// not amplify memory. The pre-fix parser produced gigabytes of imports.
    #[test]
    fn overlapping_dynsym_sections_are_bounded() {
        let start = std::time::Instant::now();
        let facts = analyze_bytes(&crafted_many_dynsym(512, 510)).unwrap();
        assert!(facts.imports.len() <= MAX_SYMBOLS);
        assert!(facts.exports.len() <= MAX_SYMBOLS);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "analysis must be bounded, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn maximum_section_count_is_bounded() {
        let start = std::time::Instant::now();
        let _ = analyze_bytes(&crafted_many_dynsym(4096, 4090));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// Regression: a relocation section whose claimed size spans the file must
    /// not spin once its entries are skipped. Work is capped by the shared scan
    /// budget, so this completes quickly and produces no findings.
    #[test]
    fn huge_relocation_section_does_not_spin() {
        let mut v = crafted_many_dynsym(3, 0);
        // Section 2: SHT_REL (no addend), link -> section 1, claims whole file.
        let st = 0x1000 + 2 * 64;
        v[st + 4..st + 8].copy_from_slice(&SHT_REL.to_le_bytes());
        v[st + 24..st + 32].copy_from_slice(&0x200u64.to_le_bytes());
        v[st + 32..st + 40].copy_from_slice(&2_900_000u64.to_le_bytes());
        v[st + 40..st + 44].copy_from_slice(&1u32.to_le_bytes());
        v[st + 56..st + 64].copy_from_slice(&16u64.to_le_bytes());
        let start = std::time::Instant::now();
        let facts = analyze_bytes(&v).unwrap();
        assert!(facts.relocations.len() <= MAX_RELOCS);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// Regression: offsets near `u64::MAX` must produce a typed error, not an
    /// overflow panic in debug builds.
    #[test]
    fn extreme_offsets_do_not_overflow_panic() {
        let mut v = synthetic_elf64();
        v.resize(128, 0);
        // e_shoff = u64::MAX - 8 with shnum forced non-zero via extended numbering
        v[40..48].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        v[58..60].copy_from_slice(&64u16.to_le_bytes());
        v[60..62].copy_from_slice(&0u16.to_le_bytes()); // shnum 0 => read shdr[0]
        let _ = analyze_bytes(&v);

        let mut d = synthetic_elf64();
        d.resize(256, 0);
        d[40..48].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
        d[60..62].copy_from_slice(&8u16.to_le_bytes());
        let _ = analyze_bytes(&d);
    }

    /// Build an ELF64 whose only relocation links to a symbol table whose
    /// `sh_offset` is near `u64::MAX`. The relocation's symbol index is non-zero,
    /// so the parser reaches `symtab.offset + sym_idx * sym_entsize` — the exact
    /// expression that used to panic on overflow. It must now be a silent skip
    /// (typed handling), never a panic.
    fn crafted_reloc_into_huge_symtab() -> Vec<u8> {
        let shoff = 0x1000u64;
        let shentsize = 64u64;
        let shnum = 4u16;
        let mut v = vec![0u8; 0x1000 + (shnum as usize) * 64 + 0x100];
        v[0..4].copy_from_slice(b"\x7fELF");
        v[4] = 2;
        v[5] = 1;
        v[6] = 1;
        v[16] = 3; // ET_DYN
        v[18] = 0x3e;
        v[40..48].copy_from_slice(&shoff.to_le_bytes());
        v[58..60].copy_from_slice(&(shentsize as u16).to_le_bytes());
        v[60..62].copy_from_slice(&shnum.to_le_bytes());

        let sec = |i: usize| shoff as usize + i * 64;
        let set = |v: &mut [u8], at: usize, bytes: [u8; 8]| v[at..at + 8].copy_from_slice(&bytes);

        // Section 1: SHT_SYMTAB with an offset that overflows when indexed.
        let s1 = sec(1);
        v[s1 + 4..s1 + 8].copy_from_slice(&2u32.to_le_bytes()); // SHT_SYMTAB
        set(&mut v, s1 + 24, (u64::MAX - 8).to_le_bytes()); // sh_offset
        set(&mut v, s1 + 32, 24u64.to_le_bytes()); // sh_size
        v[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes()); // sh_link -> strtab
        set(&mut v, s1 + 56, 24u64.to_le_bytes()); // sh_entsize

        // Section 2: SHT_STRTAB (valid).
        let s2 = sec(2);
        v[s2 + 4..s2 + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        set(&mut v, s2 + 24, 0x100u64.to_le_bytes());
        set(&mut v, s2 + 32, 0x100u64.to_le_bytes());

        // Section 3: SHT_RELA linking to the hostile symtab.
        let s3 = sec(3);
        v[s3 + 4..s3 + 8].copy_from_slice(&SHT_RELA.to_le_bytes());
        set(&mut v, s3 + 24, 0x200u64.to_le_bytes()); // sh_offset
        set(&mut v, s3 + 32, 24u64.to_le_bytes()); // sh_size
        v[s3 + 40..s3 + 44].copy_from_slice(&1u32.to_le_bytes()); // sh_link -> symtab
        set(&mut v, s3 + 56, 24u64.to_le_bytes()); // sh_entsize

        // One relocation: r_offset, then r_info with sym index 1, type 7.
        set(&mut v, 0x200, 0x4000u64.to_le_bytes());
        let info = (1u64 << 32) | 7;
        set(&mut v, 0x208, info.to_le_bytes());
        v
    }

    #[test]
    fn relocation_into_overflowing_symtab_is_skipped_not_panicking() {
        // Debug builds enable overflow checks, so a raw `+`/`*` here would panic.
        let facts = analyze_bytes(&crafted_reloc_into_huge_symtab())
            .expect("must return a typed result, not panic");
        assert!(
            facts.relocations.is_empty(),
            "an unresolvable symbol must be skipped, not fabricated"
        );
    }

    #[test]
    fn real_binary_if_present() {
        // Linux CI always has /bin/sh; if it is genuinely absent the test still
        // exercises the parser through the committed fixtures above.
        let Ok(facts) = analyze_path("/bin/sh") else {
            return;
        };
        assert_eq!(facts.bits, 64);
        assert_eq!(facts.arch, "x86-64");
        assert!(!facts.imports.is_empty());
        assert!(facts.pie);
        assert!(matches!(
            facts.relro,
            Relro::Partial | Relro::Full | Relro::None
        ));
    }
}
