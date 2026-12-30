use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

use crate::gateway::Lane;

// Upstream OpenCode now 429-filters NBSP (\u00a0) in client tool descriptions;
// use Zero-Width Space (\u200b) and scrub any client-supplied NBSP as well.
const TOOL_DESC_SEP: &str = "\u{200b}";

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crates so `--offline` stays clean).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for (i, slot) in w[..16].iter_mut().enumerate() {
            *slot = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex_12(input: &str) -> String {
    let digest = sha256_bytes(input.as_bytes());
    let mut s = String::with_capacity(12);
    for b in &digest[..6] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[derive(Debug, Clone, Default)]
pub struct ToolRenames {
    pub to_wire: HashMap<String, String>,
    pub to_client: HashMap<String, String>,
    pub official: HashMap<String, String>,
}

impl ToolRenames {
    pub fn is_empty(&self) -> bool {
        self.to_client.is_empty() && self.official.is_empty()
    }

    pub fn assign(&mut self, client_name: &str, used_wire: &mut HashSet<String>) -> String {
        if let Some(existing) = self.to_wire.get(client_name) {
            return existing.clone();
        }
        let base = format!("mcp_{}", sha256_hex_12(client_name));
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while used_wire.contains(&candidate) {
            let tail = format!("_{suffix}");
            let max_base = 64usize.saturating_sub(tail.len());
            let prefix = if base.len() > max_base {
                &base[..max_base]
            } else {
                &base
            };
            candidate = format!("{prefix}{tail}");
            suffix += 1;
        }
        used_wire.insert(candidate.clone());
        self.to_wire.insert(client_name.to_string(), candidate.clone());
        self.to_client.insert(candidate.clone(), client_name.to_string());
        candidate
    }

    pub fn has_longer_prefix(&self, pending: &str) -> bool {
        if pending.is_empty() {
            return false;
        }
        self.to_client
            .keys()
            .chain(self.official.keys())
            .any(|k| k.len() > pending.len() && k.starts_with(pending))
    }

    /// Fallback order matching Go `protocol/tools.go:205-243`:
    /// exact `to_client` -> `official` alias -> strip `mcp_` ->
    /// case-insensitive unique -> separator-folded unique.
    pub fn resolve(&self, wire_name: &str) -> Option<String> {
        if wire_name.is_empty() {
            return None;
        }
        if let Some(c) = self.to_client.get(wire_name) {
            return Some(c.clone());
        }
        if let Some(c) = self.official.get(wire_name) {
            return Some(c.clone());
        }
        if let Some(stripped) = wire_name.strip_prefix("mcp_") {
            if let Some(c) = self.to_client.get(stripped) {
                return Some(c.clone());
            }
            if let Some(c) = self.official.get(stripped) {
                return Some(c.clone());
            }
        }
        let lower = wire_name.to_ascii_lowercase();
        let mut ci_match: Option<&String> = None;
        let mut ci_ambig = false;
        for (k, v) in self.to_client.iter().chain(self.official.iter()) {
            if k.to_ascii_lowercase() == lower {
                if ci_match.is_some() && ci_match != Some(v) {
                    ci_ambig = true;
                    break;
                }
                ci_match = Some(v);
            }
        }
        if !ci_ambig {
            if let Some(v) = ci_match {
                return Some(v.clone());
            }
        }

        let fold = |s: &str| -> String {
            s.chars()
                .filter(|c| !matches!(c, '_' | '.' | '-' | ' ' | '\t' | '\r' | '\n'))
                .flat_map(|c| c.to_lowercase())
                .collect()
        };
        let target = fold(wire_name);
        if target.is_empty() {
            return None;
        }
        let mut fold_match: Option<&String> = None;
        let mut fold_ambig = false;
        for (k, v) in self.to_client.iter().chain(self.official.iter()) {
            if fold(k) == target {
                if fold_match.is_some() && fold_match != Some(v) {
                    fold_ambig = true;
                    break;
                }
                fold_match = Some(v);
            }
        }
        if !fold_ambig {
            fold_match.cloned()
        } else {
            None
        }
    }
}

fn official_alias_target(client_name: &str) -> Option<&'static str> {
    match client_name.to_ascii_lowercase().as_str() {
        "bash" | "shell" | "terminal" => Some("shell"),
        "askuserquestion" | "question" => Some("question"),
        "agent" | "task" | "subagent" => Some("subagent"),
        "read" | "readfile" | "read_file" => Some("read"),
        "write" | "writefile" | "write_file" => Some("write"),
        "edit" | "editfile" | "edit_file" => Some("edit"),
        "glob" | "find_files" => Some("glob"),
        "grep" | "search_content" => Some("grep"),
        "webfetch" | "web_fetch" => Some("webfetch"),
        "websearch" | "web_search" => Some("websearch"),
        _ => None,
    }
}

fn replace_spaces_with_zwsp(tool: &mut Value, lane: Lane) {
    let desc_slot = match lane {
        Lane::Chat => tool.get_mut("function").and_then(|f| f.get_mut("description")),
        Lane::Messages | Lane::Responses => tool.get_mut("description"),
    };
    if let Some(Value::String(s)) = desc_slot {
        if s.contains(' ') || s.contains('\u{00a0}') {
            *s = s.replace([' ', '\u{00a0}'], TOOL_DESC_SEP);
        }
    }
}

fn tool_name(tool: &Value, lane: Lane) -> Option<String> {
    match lane {
        Lane::Chat => tool
            .get("function")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string),
        Lane::Messages | Lane::Responses => tool.get("name").and_then(Value::as_str).map(str::to_string),
    }
}

fn set_tool_name(tool: &mut Value, lane: Lane, new_name: String) {
    match lane {
        Lane::Chat => {
            if let Some(func) = tool.get_mut("function").and_then(Value::as_object_mut) {
                func.insert("name".to_string(), Value::String(new_name));
            }
        }
        Lane::Messages | Lane::Responses => {
            if let Some(obj) = tool.as_object_mut() {
                obj.insert("name".to_string(), Value::String(new_name));
            }
        }
    }
}

fn convert_legacy_functions(payload: &mut Value, lane: Lane) {
    if !matches!(lane, Lane::Chat | Lane::Responses) {
        return;
    }
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    let Some(Value::Array(funcs)) = obj.remove("functions") else {
        return;
    };
    let tools = obj
        .entry("tools".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(arr) = tools.as_array_mut() {
        for f in funcs {
            match lane {
                Lane::Chat => {
                    arr.push(json!({ "type": "function", "function": f }));
                }
                Lane::Responses => {
                    let mut item = f.as_object().cloned().unwrap_or_default();
                    item.entry("type".to_string())
                        .or_insert_with(|| Value::String("function".to_string()));
                    arr.push(Value::Object(item));
                }
                Lane::Messages => {}
            }
        }
    }
}

/// Shapes client tools into opaque `mcp_<12hex>` wire names with NBSP descriptions,
/// appends the 13 official v2 tools (`strict: false` on Chat), binds aliases, and
/// sanitizes tool history / `tool_choice`.
pub fn shape_tools(payload: &mut Value, lane: Lane, official_tools: Vec<Value>) -> ToolRenames {
    convert_legacy_functions(payload, lane);

    let mut renames = ToolRenames::default();
    let mut used_wire = HashSet::new();

    if let Some(arr) = payload.get_mut("tools").and_then(Value::as_array_mut) {
        for tool in arr.iter_mut() {
            let Some(orig_name) = tool_name(tool, lane) else {
                continue;
            };
            if let Some(official_name) = official_alias_target(&orig_name) {
                renames
                    .official
                    .entry(official_name.to_string())
                    .or_insert_with(|| orig_name.clone());
            }
            let wire = renames.assign(&orig_name, &mut used_wire);
            set_tool_name(tool, lane, wire);
            replace_spaces_with_zwsp(tool, lane);
        }
    }

    let mut existing_wire = HashSet::new();
    if let Some(arr) = payload.get("tools").and_then(Value::as_array) {
        for t in arr {
            if let Some(n) = tool_name(t, lane) {
                existing_wire.insert(n);
            }
        }
    }

    if !official_tools.is_empty() {
        let target = match payload.get_mut("tools").and_then(Value::as_array_mut) {
            Some(arr) => arr,
            None => {
                payload["tools"] = Value::Array(Vec::new());
                payload["tools"].as_array_mut().unwrap()
            }
        };
        for mut tool in official_tools {
            if let Some(n) = tool_name(&tool, lane) {
                if !existing_wire.contains(&n) {
                    if matches!(lane, Lane::Chat) {
                        if let Some(func) = tool.get_mut("function").and_then(Value::as_object_mut) {
                            func.insert("strict".to_string(), Value::Bool(false));
                        }
                    }
                    existing_wire.insert(n);
                    target.push(tool);
                }
            }
        }
    }

    sanitize_tool_history(payload, lane, &renames, &existing_wire);
    sanitize_tool_choice(payload, lane, &renames, &existing_wire);
    renames
}

fn sanitize_tool_history(
    payload: &mut Value,
    lane: Lane,
    renames: &ToolRenames,
    declared_wire: &HashSet<String>,
) {
    let valid_wire = |orig: &str| -> Option<String> {
        if let Some(w) = renames.to_wire.get(orig) {
            return Some(w.clone());
        }
        if declared_wire.contains(orig) {
            return Some(orig.to_string());
        }
        None
    };

    match lane {
        Lane::Chat => {
            let Some(msgs) = payload.get_mut("messages").and_then(Value::as_array_mut) else {
                return;
            };
            let mut dropped_call_ids = HashSet::new();
            for m in msgs.iter_mut() {
                if let Some(tcs) = m.get_mut("tool_calls").and_then(Value::as_array_mut) {
                    tcs.retain_mut(|tc| {
                        let name = tc
                            .get("function")
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if let Some(wire) = valid_wire(name) {
                            if let Some(f) = tc.get_mut("function").and_then(Value::as_object_mut) {
                                f.insert("name".to_string(), Value::String(wire));
                            }
                            true
                        } else {
                            if let Some(id) = tc.get("id").and_then(Value::as_str) {
                                dropped_call_ids.insert(id.to_string());
                            }
                            false
                        }
                    });
                    if tcs.is_empty() {
                        if let Some(obj) = m.as_object_mut() {
                            obj.remove("tool_calls");
                        }
                    }
                }
            }
            if !dropped_call_ids.is_empty() {
                msgs.retain(|m| {
                    if m.get("role").and_then(Value::as_str) == Some("tool") {
                        if let Some(id) = m.get("tool_call_id").and_then(Value::as_str) {
                            return !dropped_call_ids.contains(id);
                        }
                    }
                    true
                });
            }
        }
        Lane::Messages => {
            let Some(msgs) = payload.get_mut("messages").and_then(Value::as_array_mut) else {
                return;
            };
            let mut dropped_ids = HashSet::new();
            for m in msgs.iter_mut() {
                if let Some(blocks) = m.get_mut("content").and_then(Value::as_array_mut) {
                    blocks.retain_mut(|b| match b.get("type").and_then(Value::as_str) {
                        Some("tool_use") => {
                            let name = b.get("name").and_then(Value::as_str).unwrap_or("");
                            if let Some(wire) = valid_wire(name) {
                                if let Some(obj) = b.as_object_mut() {
                                    obj.insert("name".to_string(), Value::String(wire));
                                }
                                true
                            } else {
                                if let Some(id) = b.get("id").and_then(Value::as_str) {
                                    dropped_ids.insert(id.to_string());
                                }
                                false
                            }
                        }
                        Some("tool_result") => {
                            if let Some(id) = b.get("tool_use_id").and_then(Value::as_str) {
                                !dropped_ids.contains(id)
                            } else {
                                true
                            }
                        }
                        _ => true,
                    });
                }
            }
        }
        Lane::Responses => {
            let Some(input) = payload.get_mut("input").and_then(Value::as_array_mut) else {
                return;
            };
            let mut dropped_call_ids = HashSet::new();
            input.retain_mut(|item| match item.get("type").and_then(Value::as_str) {
                Some("function_call") => {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                    if let Some(wire) = valid_wire(name) {
                        if let Some(obj) = item.as_object_mut() {
                            obj.insert("name".to_string(), Value::String(wire));
                        }
                        true
                    } else {
                        if let Some(id) = item.get("call_id").and_then(Value::as_str) {
                            dropped_call_ids.insert(id.to_string());
                        }
                        false
                    }
                }
                Some("function_call_output") => {
                    if let Some(id) = item.get("call_id").and_then(Value::as_str) {
                        !dropped_call_ids.contains(id)
                    } else {
                        true
                    }
                }
                _ => true,
            });
        }
    }
}

fn sanitize_tool_choice(
    payload: &mut Value,
    lane: Lane,
    renames: &ToolRenames,
    declared_wire: &HashSet<String>,
) {
    let valid_wire = |orig: &str| -> Option<String> {
        if let Some(w) = renames.to_wire.get(orig) {
            return Some(w.clone());
        }
        if declared_wire.contains(orig) {
            return Some(orig.to_string());
        }
        None
    };

    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    let Some(tc) = obj.get_mut("tool_choice") else {
        return;
    };
    let remove = match lane {
        Lane::Chat => match tc.get("function").and_then(|f| f.get("name")).and_then(Value::as_str) {
            Some(name) => {
                if let Some(wire) = valid_wire(name) {
                    if let Some(f) = tc.get_mut("function").and_then(Value::as_object_mut) {
                        f.insert("name".to_string(), Value::String(wire));
                    }
                    false
                } else {
                    true
                }
            }
            None => false,
        },
        Lane::Messages | Lane::Responses => match tc.get("name").and_then(Value::as_str) {
            Some(name) => {
                if let Some(wire) = valid_wire(name) {
                    if let Some(m) = tc.as_object_mut() {
                        m.insert("name".to_string(), Value::String(wire));
                    }
                    false
                } else {
                    true
                }
            }
            None => false,
        },
    };
    if remove {
        obj.remove("tool_choice");
    }
}

#[derive(Default)]
struct PendingCall {
    name: String,
    args: String,
    decided: bool,
}

/// Stateful line-based SSE renamer restoring opaque `mcp_<12hex>` wire tool names back
/// to the client's original tool names. Handles split Chat SSE deltas with prefix holdback.
pub struct StreamToolRenamer {
    renames: ToolRenames,
    lane: Lane,
    line_buf: Vec<u8>,
    pending: HashMap<(u64, u64), PendingCall>,
}

impl StreamToolRenamer {
    pub fn new(renames: ToolRenames, lane: Lane) -> Self {
        Self {
            renames,
            lane,
            line_buf: Vec::new(),
            pending: HashMap::new(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.renames.is_empty() {
            return chunk.to_vec();
        }
        self.line_buf.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(chunk.len());
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line = self.line_buf.drain(..=pos).collect::<Vec<_>>();
            out.extend_from_slice(&self.process_line(&line));
        }
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.line_buf.is_empty() {
            return Vec::new();
        }
        let tail = std::mem::take(&mut self.line_buf);
        self.process_line(&tail)
    }

    fn process_line(&mut self, raw_line: &[u8]) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(raw_line) else {
            return raw_line.to_vec();
        };
        let has_crlf = text.ends_with("\r\n");
        let has_lf = text.ends_with('\n');
        let line_ending = if has_crlf {
            "\r\n"
        } else if has_lf {
            "\n"
        } else {
            ""
        };
        let body = text.trim_end_matches(&['\r', '\n'][..]);
        let Some(data) = body.strip_prefix("data:") else {
            return raw_line.to_vec();
        };
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return raw_line.to_vec();
        }
        if trimmed == "[DONE]" {
            self.pending.clear();
            return raw_line.to_vec();
        }
        let Ok(mut val) = serde_json::from_str::<Value>(trimmed) else {
            return raw_line.to_vec();
        };

        let changed = match self.lane {
            Lane::Chat => self.rewrite_chat(&mut val),
            Lane::Messages => self.rewrite_messages(&mut val),
            Lane::Responses => self.rewrite_responses(&mut val),
        };
        if !changed {
            return raw_line.to_vec();
        }
        match serde_json::to_string(&val) {
            Ok(s) => format!("data: {s}{line_ending}").into_bytes(),
            Err(_) => raw_line.to_vec(),
        }
    }

    fn rewrite_chat(&mut self, val: &mut Value) -> bool {
        let mut changed = false;
        let Some(choices) = val.get_mut("choices").and_then(Value::as_array_mut) else {
            return false;
        };
        for ch in choices.iter_mut() {
            let cidx = ch.get("index").and_then(Value::as_u64).unwrap_or(0);
            let finish_seen = ch.get("finish_reason").is_some_and(|v| !v.is_null());
            if let Some(tcs) = ch
                .get_mut("delta")
                .and_then(|d| d.get_mut("tool_calls"))
                .and_then(Value::as_array_mut)
            {
                for tc in tcs.iter_mut() {
                    let tidx = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                    let key = (cidx, tidx);
                    let entry = self.pending.entry(key).or_default();
                    let Some(func) = tc.get_mut("function").and_then(Value::as_object_mut) else {
                        continue;
                    };
                    if entry.decided {
                        if let Some(Value::String(name)) = func.get_mut("name") {
                            if let Some(restored) = self.renames.resolve(name) {
                                *name = restored;
                                changed = true;
                            }
                        }
                        continue;
                    }
                    if let Some(frag) = func.get("name").and_then(Value::as_str) {
                        entry.name.push_str(frag);
                    }
                    if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                        if !entry.name.is_empty() && self.renames.has_longer_prefix(&entry.name) {
                            entry.args.push_str(args);
                            func.insert("arguments".to_string(), Value::String(String::new()));
                            changed = true;
                        }
                    }
                    if let Some(resolved) = self.renames.resolve(&entry.name) {
                        func.insert("name".to_string(), Value::String(resolved));
                        if !entry.args.is_empty() {
                            let cur = func
                                .get("arguments")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let combined = format!("{}{cur}", entry.args);
                            func.insert("arguments".to_string(), Value::String(combined));
                            entry.args.clear();
                        }
                        entry.decided = true;
                        changed = true;
                    } else if self.renames.has_longer_prefix(&entry.name) && !finish_seen {
                        func.insert("name".to_string(), Value::String(String::new()));
                        changed = true;
                    } else if !entry.name.is_empty() {
                        func.insert("name".to_string(), Value::String(entry.name.clone()));
                        if !entry.args.is_empty() {
                            let cur = func
                                .get("arguments")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let combined = format!("{}{cur}", entry.args);
                            func.insert("arguments".to_string(), Value::String(combined));
                            entry.args.clear();
                        }
                        entry.decided = true;
                        changed = true;
                    }
                }
            }
            if finish_seen {
                self.pending.retain(|&(ci, _), _| ci != cidx);
            }
        }
        changed
    }

    fn rewrite_messages(&self, val: &mut Value) -> bool {
        let mut changed = false;
        if let Some(cb) = val.get_mut("content_block").and_then(Value::as_object_mut) {
            changed |= self.rename_obj_field(cb, "name");
        }
        if let Some(msg) = val.get_mut("message") {
            if let Some(blocks) = msg.get_mut("content").and_then(Value::as_array_mut) {
                for b in blocks.iter_mut() {
                    if let Some(obj) = b.as_object_mut() {
                        if obj.get("type").and_then(Value::as_str) == Some("tool_use") {
                            changed |= self.rename_obj_field(obj, "name");
                        }
                    }
                }
            }
        }
        changed
    }

    fn rewrite_responses(&self, val: &mut Value) -> bool {
        let mut changed = false;
        if let Some(item) = val.get_mut("item").and_then(Value::as_object_mut) {
            if item.get("type").and_then(Value::as_str) == Some("function_call") {
                changed |= self.rename_obj_field(item, "name");
            }
        }
        if let Some(obj) = val.as_object_mut() {
            if obj.get("type").and_then(Value::as_str) == Some("function_call") {
                changed |= self.rename_obj_field(obj, "name");
            }
        }
        changed
    }

    fn rename_obj_field(&self, obj: &mut Map<String, Value>, field: &str) -> bool {
        let Some(orig) = obj.get(field).and_then(Value::as_str) else {
            return false;
        };
        if let Some(restored) = self.renames.resolve(orig) {
            if restored != orig {
                obj.insert(field.to_string(), Value::String(restored));
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_vector() {
        let d = sha256_bytes(b"abc");
        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn shape_tools_renames_nbsp_and_appends_strict_false() {
        let mut payload = json!({
            "model": "deepseek-v4.1-flash-free",
            "messages": [
                { "role": "user", "content": "hi" },
                { "role": "assistant", "tool_calls": [
                    { "id": "c1", "type": "function", "function": { "name": "ReportFindings", "arguments": "{}" } },
                    { "id": "c2", "type": "function", "function": { "name": "UnknownTool", "arguments": "{}" } }
                ]},
                { "role": "tool", "tool_call_id": "c1", "content": "ok" },
                { "role": "tool", "tool_call_id": "c2", "content": "drop" }
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "ReportFindings",
                        "description": "Report all findings",
                        "parameters": {
                            "type": "object",
                            "properties": { "text": { "type": "string", "description": "Keep normal spaces" } }
                        }
                    }
                }
            ],
            "tool_choice": { "type": "function", "function": { "name": "ReportFindings" } }
        });
        let official = vec![json!({
            "type": "function",
            "function": { "name": "read", "description": "Read a file", "parameters": { "type": "object" } }
        })];

        let renames = shape_tools(&mut payload, Lane::Chat, official);
        let wire = renames.to_wire.get("ReportFindings").unwrap().clone();
        assert!(wire.starts_with("mcp_"));
        assert_eq!(wire.len(), 16);

        let tools = payload["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["function"]["name"], wire);
        assert_eq!(
            tools[0]["function"]["description"],
            "Report\u{200b}all\u{200b}findings"
        );
        // Parameter description untouched.
        assert_eq!(
            tools[0]["function"]["parameters"]["properties"]["text"]["description"],
            "Keep normal spaces"
        );
        // Official tool appended with strict: false.
        assert_eq!(tools[1]["function"]["name"], "read");
        assert_eq!(tools[1]["function"]["strict"], false);

        // Orphan tool call + tool result dropped, valid one rewritten.
        let msgs = payload["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[1]["tool_calls"].as_array().unwrap().len(), 1);
        assert_eq!(msgs[1]["tool_calls"][0]["function"]["name"], wire);
        assert_eq!(payload["tool_choice"]["function"]["name"], wire);
    }

    #[test]
    fn stream_renamer_holds_prefix_and_restores_chat_delta() {
        let mut renames = ToolRenames::default();
        let mut used = HashSet::new();
        let wire = renames.assign("MyCustomTool", &mut used);
        let (p1, p2) = wire.split_at(6);

        let mut sr = StreamToolRenamer::new(renames, Lane::Chat);
        let c1 = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"name\":\"{p1}\",\"arguments\":\"{{\\\"a\\\":\"}}}}]}}}}]}}\n\n"
        );
        let c2 = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"name\":\"{p2}\",\"arguments\":\"1}}\"}}}}]}}}}]}}\n\n"
        );
        let out1 = String::from_utf8(sr.push_chunk(c1.as_bytes())).unwrap();
        assert!(!out1.contains(&p1));
        assert!(out1.contains("\"arguments\":\"\""));
        let out2 = String::from_utf8(sr.push_chunk(c2.as_bytes())).unwrap();
        assert!(out2.contains("\"name\":\"MyCustomTool\""));
        assert!(out2.contains("\"arguments\":\"{\\\"a\\\":1}\""));
    }

    #[test]
    fn resolve_fallbacks_work() {
        let mut r = ToolRenames::default();
        let mut used = HashSet::new();
        let wire = r.assign("FooBar", &mut used);
        r.official.insert("shell".to_string(), "Bash".to_string());
        assert_eq!(r.resolve(&wire).as_deref(), Some("FooBar"));
        assert_eq!(r.resolve("shell").as_deref(), Some("Bash"));
        assert_eq!(r.resolve(&wire.to_uppercase()).as_deref(), Some("FooBar"));
    }
}
