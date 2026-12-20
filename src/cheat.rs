//! Address cheats for the Zeebx core.
//!
//! Three kinds, all driven by a `cheats.json` placed next to the game's `.mod`:
//!
//! * **`patch`** (default): write the value once on the first `advance`, before the guest runs.
//!   Used for code patches. The frontend re-verifies each `patch` periodically (see the caller)
//!   and rewrites it when the memory drifted — that is what makes save states written under an
//!   older `cheats.json` heal instead of resurrecting old code.
//! * **`lock`**: write the value every turn. Freezes a data field the game keeps changing at a
//!   *stable* address.
//! * **`scan`**: every verification tick, read `[addr, addr+value)` as one flat region and log
//!   every dword equal to 100 whose owning object (address − 0x134) has not been reported yet.
//!   For each new object it prints `obj+0` (vtable word), `obj+0x128`, `obj+0x12c` (current HP)
//!   and the object address — the raw data needed to design a player-vs-enemy signature.
//!
//! ```json
//! [
//!   { "addr": "0x1a420", "value": "0xeb059ab6" },                       // patch (default)
//!   { "addr": "0x3339c", "value": "0xe3a00000" },                       // NOP the tempo store
//!   { "addr": "0x100123", "value": 99, "size": 1, "kind": "lock" },     // freeze a byte
//!   { "addr": "0x10000000", "value": "0x300000", "kind": "scan" }       // heap probe
//! ]
//! ```
//! `addr`/`value` accept a JSON number or a decimal/`0x…` string; `size` is 1, 2 or 4 (default 4);
//! `kind` is `patch`, `lock` or `scan`; `enable` defaults to true.

use crate::cpu::CpuBackend;
use serde::Deserialize;
use std::path::Path;

/// How a cheat is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Write once on the first run; re-verified periodically by the caller.
    Patch,
    /// Re-assert every turn (freeze a stable data value).
    Lock,
    /// Periodically scan a memory region for objects whose +0x134 reads 100.
    Scan,
}

/// One address patch/lock/scan.
#[derive(Debug, Clone)]
pub struct Cheat {
    pub addr: u32,
    /// 1, 2 or 4 bytes.
    pub size: u8,
    pub value: u32,
    pub kind: Kind,
    pub enable: bool,
}

impl Cheat {
    pub fn apply<C: CpuBackend>(&self, cpu: &mut C) {
        if !self.enable {
            return;
        }
        match self.size {
            1 => {
                let _ = cpu.write_mem(self.addr, &[self.value as u8]);
            }
            2 => {
                let _ = cpu.write_mem(self.addr, &(self.value as u16).to_le_bytes());
            }
            _ => {
                let _ = cpu.write_u32(self.addr, self.value);
            }
        }
    }

    /// Current bytes at `addr` (little-endian, `size` wide), or `None` when unreadable.
    pub fn peek<C: CpuBackend>(&self, cpu: &C) -> Option<u32> {
        if !self.enable {
            return None;
        }
        let mut buf = [0u8; 4];
        cpu.read_mem(self.addr, &mut buf).ok()?;
        Some(match self.size {
            1 => buf[0] as u32,
            2 => u16::from_le_bytes([buf[0], buf[1]]) as u32,
            _ => u32::from_le_bytes(buf),
        })
    }
}

/// Heap probe: scans `[base, base+span)` for dwords equal to 100 (the max-HP slot at
/// `obj+0x134`), reports each object that has not been reported before, and prints the
/// fields a signature needs: `obj+0`, `obj+0x128`, `obj+0x12c`. `seen` keeps addresses
/// already logged so repeated scans stay quiet once the picture stops changing.
pub fn scan<C: CpuBackend>(cpu: &mut C, base: u32, span: u32, seen: &mut std::collections::BTreeSet<u32>) {
    let span = span.min(0x0040_0000); // cap a single probe at 4 MiB
    if span < 4 {
        return;
    }
    let mut buf = vec![0u8; span as usize];
    if cpu.read_mem(base, &mut buf).is_err() {
        crate::logging!(crate::logging::Level::Warning, "cheat",
            "scan: read of 0x{base:08x}+0x{span:x} failed");
        return;
    }
    let mut fresh = 0usize;
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        let v = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if v == 100 {
            let obj = (base + i as u32).wrapping_sub(0x134);
            if seen.insert(obj) {
                fresh += 1;
                if fresh <= 12 {
                    let mut f0 = [0u8; 4];
                    let mut f128 = [0u8; 4];
                    let mut f12c = [0u8; 4];
                    let vt = cpu.read_mem(obj, &mut f0).ok()
                        .map(|_| u32::from_le_bytes(f0)).unwrap_or(0);
                    let c128 = cpu.read_mem(obj + 0x128, &mut f128).ok()
                        .map(|_| u32::from_le_bytes(f128)).unwrap_or(0);
                    let c12c = cpu.read_mem(obj + 0x12c, &mut f12c).ok()
                        .map(|_| u32::from_le_bytes(f12c)).unwrap_or(0);
                    crate::logging!(crate::logging::Level::Warning, "cheat",
                        "scan obj 0x{obj:08x} +0=0x{vt:08x} +0x128=0x{c128:08x} +0x12c={c12c} +0x134=100");
                }
            }
        }
        i += 4;
    }
    if fresh > 0 {
        crate::logging!(crate::logging::Level::Warning, "cheat",
            "scan: {fresh} new object(s) in 0x{base:08x}+0x{span:x}");
    }
}

/// Lenient u32: number, or decimal/`0x…` string.
fn de_num<'de, D>(d: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Num {
        N(u64),
        S(String),
    }
    let v = match Num::deserialize(d)? {
        Num::N(n) => n,
        Num::S(s) => {
            let s = s.trim();
            let neg = s.starts_with('-');
            let s = s.trim_start_matches('-');
            let (hex, digits) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(r) => (true, r),
                None => (s.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')), s),
            };
            let parsed =
                if hex { u64::from_str_radix(digits, 16) } else { digits.parse::<u64>() };
            match parsed {
                Ok(x) => {
                    if neg {
                        (x as i64) as u64
                    } else {
                        x
                    }
                }
                Err(e) => return Err(serde::de::Error::custom(e)),
            }
        }
    };
    Ok(v as u32)
}

#[derive(Deserialize)]
struct RawCheat {
    #[serde(deserialize_with = "de_num")]
    addr: u32,
    #[serde(default = "default_size")]
    size: u8,
    #[serde(deserialize_with = "de_num")]
    value: u32,
    #[serde(default)]
    kind: KindField,
    #[serde(default = "default_true")]
    enable: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum KindField {
    #[default]
    Patch,
    Lock,
    Scan,
}

fn default_size() -> u8 {
    4
}
fn default_true() -> bool {
    true
}

/// Load `cheats.json` from the game's directory (the `.mod`'s folder). Empty when absent or
/// malformed; a parse error is reported on stderr, never fatal.
pub fn load(root: &Path) -> Vec<Cheat> {
    let path = root.join("cheats.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let text = text.trim_start_matches('\u{feff}');
    match serde_json::from_str::<Vec<RawCheat>>(&text) {
        Ok(raw) => {
            let list: Vec<Cheat> = raw
                .into_iter()
                .map(|r| Cheat {
                    addr: r.addr,
                    size: r.size,
                    value: r.value,
                    kind: match r.kind {
                        KindField::Patch => Kind::Patch,
                        KindField::Lock => Kind::Lock,
                        KindField::Scan => Kind::Scan,
                    },
                    enable: r.enable,
                })
                .collect();
            if !list.is_empty() {
                crate::logging!(
                    crate::logging::Level::Info,
                    "cheat",
                    "{} entr(s) from {}",
                    list.len(),
                    path.display()
                );
            }
            list
        }
        Err(e) => {
            crate::logging!(
                crate::logging::Level::Warning,
                "cheat",
                "failed to parse {}: {}",
                path.display(),
                e
            );
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_kinds_and_lenient() {
        let json = r#"[{"addr":"0x1a420","value":"0xeb059ab6"},{"addr":0x3339c,"value":3917557760},{"addr":0x100123,"value":99,"size":1,"kind":"lock"},{"addr":"0x10000000","value":"0x300000","kind":"scan"}]"#;
        let v: Vec<RawCheat> = serde_json::from_str(json).unwrap();
        assert_eq!(v[0].addr, 0x1a420);
        assert!(matches!(v[0].kind, KindField::Patch));
        assert!(matches!(v[2].kind, KindField::Lock));
        assert!(matches!(v[3].kind, KindField::Scan));
        assert_eq!(v[3].value, 0x300000);
    }

    #[test]
    fn load_tolerates_utf8_bom() {
        let dir = std::env::temp_dir().join(format!("zeebx-cheat-bom-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("cheats.json"),
            "\u{feff}[{\"addr\":\"0x1a420\",\"value\":\"0xeb059ab6\"}]",
        )
        .unwrap();
        let cheats = load(&dir);
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(cheats.len(), 1, "BOM must not make the file parse as empty");
        assert_eq!(cheats[0].addr, 0x1a420);
    }
}
