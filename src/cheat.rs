//! Address cheats for the Zeebx core.
//!
//! Two kinds, both driven by a `cheats.json` placed next to the game's `.mod`:
//!
//! * **`patch`** (default): write the value **once**, on the first `advance`, before the guest
//!   runs. Used for code patches (redirecting an instruction, NOPing a store). Writing once means
//!   the JIT is not invalidated every frame, and doing it before the block runs means the patched
//!   bytes are what the guest executes. Code patches must live at stable addresses (the module is
//!   loaded at `MODULE_BASE`, so code/data addresses are fixed).
//! * **`lock`**: write the value **every turn**. Used to freeze a data field the game keeps
//!   changing at a *stable* address.
//!
//! ```json
//! [
//!   { "addr": "0x1a420", "value": "0xeb059ab6" },                    // patch (default)
//!   { "addr": "0x3339c", "value": "0xe3a00000" },                    // NOP the tempo store
//!   { "addr": "0x100123", "value": 99, "size": 1, "kind": "lock" }   // freeze a stable byte
//! ]
//! ```
//! `addr`/`value` accept a JSON number or a decimal/`0x…` string; `size` is 1, 2 or 4 (default 4);
//! `kind` is `patch` or `lock` (default `patch`); `enable` defaults to true.

use crate::cpu::CpuBackend;
use serde::Deserialize;
use std::path::Path;

/// How a cheat is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Write once on the first run (code patches).
    Patch,
    /// Re-assert every turn (freeze a stable data value).
    Lock,
}

/// One address patch/lock.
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
    // Windows Notepad and PowerShell's `Set-Content -Encoding UTF8` prepend a UTF-8 BOM, and
    // `serde_json::from_str` rejects it outright → the file parses as *empty* and every cheat
    // silently no-ops on Android while working when hand-edited on Linux. Trim it unconditionally.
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
        let json = r#"[{"addr":"0x1a420","value":"0xeb059ab6"},{"addr":0x3339c,"value":3917557760},{"addr":0x100123,"value":99,"size":1,"kind":"lock"}]"#;
        let v: Vec<RawCheat> = serde_json::from_str(json).unwrap();
        assert_eq!(v[0].addr, 0x1a420);
        assert_eq!(v[0].value, 0xeb059ab6);
        assert!(matches!(v[0].kind, KindField::Patch)); // default
        assert_eq!(v[1].size, 4);
        assert!(matches!(v[2].kind, KindField::Lock));
        assert_eq!(v[2].size, 1);
    }

    #[test]
    fn load_tolerates_utf8_bom() {
        // The exact regression: a BOM'd file must still yield cheats, not silently nothing.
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
