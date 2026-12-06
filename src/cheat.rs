//! Address-lock / patch cheats, applied by the core every turn.
//!
//! A cheat writes a fixed value to a guest address. Because the module is loaded at a fixed
//! base (`loader` maps it at 0x10000), **code addresses are stable**, so a "lock" can also be a
//! code patch that disables a store (e.g. invincibility = skip the HP store). Entries come from a
//! `cheats.json` placed next to the game's `.mod`, so no UI change is needed and every frontend
//! (Android included) gets the feature from the shared core.
//!
//! `cheats.json` is a JSON array:
//! ```json
//! [
//!   { "addr": "0x1a420", "size": 4, "value": "0xeb011639" },
//!   { "addr": 0x5fd0c,   "size": 4, "value": 0xe92d4008, "enable": true }
//! ]
//! ```
//! `addr`/`value` accept a JSON number or a decimal / `0x…` string; `size` is 1, 2 or 4 (default 4);
//! `enable` defaults to true. Everything is re-applied on every `Machine::advance`, so it also
//! survives a guest that rewrites the byte.

use crate::cpu::CpuBackend;
use serde::Deserialize;
use std::path::Path;

/// One address lock/patch.
#[derive(Debug, Clone)]
pub struct Cheat {
    pub addr: u32,
    /// 1, 2 or 4 bytes.
    pub size: u8,
    pub value: u32,
    pub enable: bool,
    /// true (default): write once after boot (code patches). false: re-assert every turn (value locks).
    pub once: bool,
}

impl Cheat {
    /// Write this cheat's value into the guest. No-op when disabled. Errors (an unmapped address)
    /// are ignored: a cheat for a state the game is not in simply does not take.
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

/// Lenient u32: accepts a number, or a string in decimal or `0x…`/hex.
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
            let (neg, body) = match s.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, s),
            };
            let (hex, digits) = match body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
                Some(rest) => (true, rest),
                None => (body.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')), body),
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
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default = "default_true")]
    once: bool,
}

fn default_size() -> u8 {
    4
}
fn default_true() -> bool {
    true
}

/// Load `cheats.json` from the game's own directory (the `.mod`'s folder). Returns an empty list
/// when the file is absent or malformed; a malformed file is reported on stderr, not fatal.
pub fn load(root: &Path) -> Vec<Cheat> {
    let path = root.join("cheats.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    match serde_json::from_str::<Vec<RawCheat>>(&text) {
        Ok(raw) => {
            let list: Vec<Cheat> = raw
                .into_iter()
                .map(|r| Cheat {
                    addr: r.addr,
                    size: r.size,
                    value: r.value,
                    enable: r.enable,
                    once: r.once,
                })
                .collect();
            if !list.is_empty() {
                eprintln!("cheat: {} entr(s) from {}", list.len(), path.display());
            }
            list
        }
        Err(e) => {
            eprintln!("cheat: failed to parse {}: {}", path.display(), e);
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_number_hex_and_string() {
        let json = r#"[{"addr":107552,"size":4,"value":"0xeb011639"},{"addr":"0x5fd0c","value":3917557768}]"#;
        let v: Vec<RawCheat> = serde_json::from_str(json).unwrap();
        assert_eq!(v[0].addr, 0x1a420);
        assert_eq!(v[0].value, 0xeb011639);
        assert_eq!(v[1].addr, 0x5fd0c);
        assert_eq!(v[1].size, 4); // default
        assert!(v[1].enable); // default
    }
}
