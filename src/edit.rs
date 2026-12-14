//! Patch only changed mapping entries. The typed configuration remains the
//! authority: reparse and compare the entire result before replacing the file.
use crate::config::Config;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{ops::Range, path::Path};
use tree_sitter::{Node, Parser};

type Edits = Vec<(Range<usize>, String)>;
fn mapping(mut n: Node<'_>) -> Result<Node<'_>> {
    while !matches!(n.kind(), "block_mapping" | "flow_mapping") {
        let mut walk = n.walk();
        n = n
            .named_children(&mut walk)
            .find(|v| !v.is_extra())
            .context("expected an editable YAML mapping")?;
    }
    Ok(n)
}
fn keep_comments(node: Node<'_>, text: &str, out: &mut String) {
    if node.kind() == "comment" {
        out.push_str(&" ".repeat(node.start_position().column));
        out.push_str(text[node.byte_range()].trim_end_matches('\r'));
        out.push_str(if text.contains("\r\n") { "\r\n" } else { "\n" });
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        keep_comments(child, text, out)
    }
}
fn patch_map(text: &str, node: Node<'_>, old: &Value, new: &Value, out: &mut Edits) -> Result<()> {
    let map = mapping(node)?;
    let flow = map.kind() == "flow_mapping";
    let mut cursor = map.walk();
    let pairs: Vec<_> = map
        .named_children(&mut cursor)
        .filter(|p| p.kind().ends_with("_pair"))
        .collect();
    let mut kept = 0;
    // For flow mappings keep exactly the comma before each surviving non-first entry.
    for (i, pair) in pairs.iter().enumerate() {
        let key = pair.child_by_field_name("key").context("missing key")?;
        let k: String = serde_yaml::from_str(&text[key.byte_range()])?;
        let deleted = !old[&k].is_null() && new[&k].is_null();
        if flow && i > 0 && (deleted || kept == 0) {
            let comma = pair
                .prev_sibling()
                .and_then(|mut v| {
                    while v.is_extra() {
                        v = v.prev_sibling()?;
                    }
                    Some(v)
                })
                .context("missing separator")?;
            ensure!(comma.kind() == ",", "unexpected YAML separator");
            out.push((comma.byte_range(), String::new()));
        }
        if deleted {
            let mut range = pair.byte_range();
            if !flow {
                let start = text[..range.start].rfind('\n').map_or(0, |n| n + 1);
                if text[start..range.start].trim().is_empty() {
                    range.start = start;
                }
                range.end = range.start + text[range.clone()].trim_end().len();
                if text[range.end..].starts_with("\r\n") {
                    range.end += 2
                } else if text[range.end..].starts_with('\n') {
                    range.end += 1
                }
            }
            let mut comments = String::new();
            keep_comments(*pair, text, &mut comments);
            out.push((range, comments));
            continue;
        }
        kept += 1;
        if old[&k] == new[&k] {
            continue;
        }
        let value = pair
            .child_by_field_name("value")
            .context("missing YAML value")?;
        if old[&k].is_object() && new[&k].is_object() {
            patch_map(text, value, &old[&k], &new[&k], out)?;
        } else {
            let replacement = if text[value.byte_range()].starts_with('\'') {
                format!(
                    "'{}'",
                    new[&k].as_str().unwrap_or_default().replace('\'', "''")
                )
            } else {
                new[&k].to_string()
            };
            out.push((value.byte_range(), replacement));
        }
    }
    let added: Vec<_> = new
        .as_object()
        .context("expected mapping")?
        .iter()
        .filter(|(k, _)| old[k].is_null())
        .collect();
    if !added.is_empty() {
        let pos = map.start_byte() + usize::from(flow);
        let mut insert = String::new();
        for (key, val) in added {
            if flow {
                insert.push_str(&format!("{}: {val}, ", serde_json::to_string(key)?));
            } else {
                let yaml = serde_yaml::to_string(&serde_json::json!({(key):val}))?;
                let indent = " ".repeat(map.start_position().column);
                for line in yaml.lines() {
                    insert.push_str(line);
                    insert.push_str(if text.contains("\r\n") { "\r\n" } else { "\n" });
                    insert.push_str(&indent);
                }
            }
        }
        out.push((pos..pos, insert));
    }
    Ok(())
}
pub fn patch(text: &str, before: &Config, after: &Config, path: &Path) -> Result<String> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_yaml::LANGUAGE.into())?;
    let tree = parser.parse(text, None).context("cannot parse YAML")?;
    ensure!(
        !tree.root_node().has_error(),
        "cannot safely edit this YAML"
    );
    let mut edits = vec![];
    let mut old = before.compact()?;
    let new = after.compact()?;
    let original: serde_yaml::Value = serde_yaml::from_str(text)?;
    // An explicitly empty mapping is still an insertion point.
    for section in ["profiles", "listeners"] {
        if original[section].is_mapping() && old[section].is_null() && !new[section].is_null() {
            old[section] = serde_json::json!({});
        }
    }
    patch_map(text, tree.root_node(), &old, &new, &mut edits)?;
    edits.sort_by_key(|(r, _)| (r.start, r.end));
    let mut result = text.to_string();
    for (range, value) in edits.into_iter().rev() {
        result.replace_range(range, &value);
    }
    if result
        .lines()
        .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
    {
        result.push_str("\n{}\n");
    }
    let mut check: Config = serde_yaml::from_str(&result)
        .map_err(|_| anyhow::anyhow!("cannot safely edit this YAML"))?;
    check.validate(path)?;
    ensure!(
        serde_json::to_value(check)? == serde_json::to_value(after)?,
        "unexpected changes to saved settings"
    );
    Ok(result)
}
