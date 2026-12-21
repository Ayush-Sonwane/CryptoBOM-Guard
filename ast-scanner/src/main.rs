use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::process;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub algorithm: String,
    pub line: usize,
    pub indicator: String,
}

fn normalize_hash_name(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "md5" => Some("MD5"),
        "sha1" | "sha-1" => Some("SHA-1"),
        _ => None,
    }
}

fn unquote_string(node: Node, src: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let text = node.utf8_text(src).ok()?;
    let trimmed = text.trim();
    for prefix in ["r\"", "R\"", "u\"", "U\"", "f\"", "F\"", "r'", "R'", "u'", "U'", "f'", "F'"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.strip_suffix(&prefix[prefix.len() - 1..]).map(str::to_string);
        }
    }
    if trimmed.len() >= 2 {
        let first = trimmed.chars().next()?;
        let last = trimmed.chars().last()?;
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            return Some(trimmed[1..trimmed.len() - 1].to_string());
        }
    }
    None
}

fn first_string_arg(args_node: Node, src: &[u8]) -> Option<String> {
    let mut cursor = args_node.walk();
    for child in args_node.children(&mut cursor) {
        if child.kind() == "string" {
            return unquote_string(child, src);
        }
    }
    None
}

pub fn scan_python_source(source_code: &str) -> Vec<Finding> {
    let src = source_code.as_bytes();
    let mut parser = Parser::new();
    let language = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&language)
        .expect("Failed to load Python grammar into Tree-sitter parser");

    let tree = match parser.parse(source_code, None) {
        Some(t) => t,
        None => return Vec::new(),
    };

    // Local name -> canonical target ("hashlib", "hashlib.md5", "hashlib.sha1")
    let mut module_aliases: HashSet<String> = HashSet::from(["hashlib".to_string()]);
    let mut direct_hash_aliases: HashMap<String, &'static str> = HashMap::new();
    let mut findings: Vec<Finding> = Vec::new();

    // Pass 1: collect imports & aliases from AST only (ignores comments/strings).
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "import_statement" => {
                let mut c = node.walk();
                for child in node.children(&mut c) {
                    if child.kind() == "aliased_import" {
                        let name = child.child_by_field_name("name");
                        let alias = child.child_by_field_name("alias");
                        if let (Some(n), Some(a)) = (name, alias) {
                            if n.utf8_text(src).ok() == Some("hashlib") {
                                if let Ok(a_txt) = a.utf8_text(src) {
                                    module_aliases.insert(a_txt.to_string());
                                }
                            }
                        }
                    } else if child.kind() == "dotted_name" {
                        if child.utf8_text(src).ok() == Some("hashlib") {
                            module_aliases.insert("hashlib".to_string());
                        }
                    }
                }
            }
            "import_from_statement" => {
                let module_ok = node
                    .child_by_field_name("module_name")
                    .and_then(|m| m.utf8_text(src).ok())
                    == Some("hashlib");
                if module_ok {
                    let mut c = node.walk();
                    for child in node.children(&mut c) {
                        if child.kind() == "dotted_name" {
                            if let Ok(txt) = child.utf8_text(src) {
                                if let Some(alg) = normalize_hash_name(txt) {
                                    direct_hash_aliases.insert(txt.to_string(), alg);
                                }
                            }
                        } else if child.kind() == "aliased_import" {
                            let orig = child
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(src).ok());
                            let alias = child
                                .child_by_field_name("alias")
                                .and_then(|a| a.utf8_text(src).ok());
                            if let (Some(o), Some(a)) = (orig, alias) {
                                if let Some(alg) = normalize_hash_name(o) {
                                    direct_hash_aliases.insert(a.to_string(), alg);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for child in node.children(&mut c) {
            stack.push(child);
        }
    }

    // Pass 2: inspect call nodes only.
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "call" {
            let line = node.start_position().row + 1;
            if let Some(func) = node.child_by_field_name("function") {
                match func.kind() {
                    "identifier" => {
                        if let Ok(name) = func.utf8_text(src) {
                            if let Some(&alg) = direct_hash_aliases.get(name) {
                                findings.push(Finding {
                                    algorithm: alg.to_string(),
                                    line,
                                    indicator: format!("{name}(...)"),
                                });
                            }
                        }
                    }
                    "attribute" => {
                        let obj = func
                            .child_by_field_name("object")
                            .and_then(|n| n.utf8_text(src).ok());
                        let attr = func
                            .child_by_field_name("attribute")
                            .and_then(|n| n.utf8_text(src).ok());
                        if let (Some(obj), Some(attr)) = (obj, attr) {
                            if module_aliases.contains(obj) {
                                if let Some(alg) = normalize_hash_name(attr) {
                                    findings.push(Finding {
                                        algorithm: alg.to_string(),
                                        line,
                                        indicator: format!("{obj}.{attr}(...)"),
                                    });
                                } else if attr == "new" {
                                    if let Some(args) = node.child_by_field_name("arguments") {
                                        if let Some(algo_arg) = first_string_arg(args, src) {
                                            if let Some(alg) = normalize_hash_name(&algo_arg) {
                                                findings.push(Finding {
                                                    algorithm: alg.to_string(),
                                                    line,
                                                    indicator: format!("{obj}.new(\"{algo_arg}\")"),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut c = node.walk();
        for child in node.children(&mut c) {
            stack.push(child);
        }
    }

    findings.sort_by_key(|f| f.line);
    findings
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <path-to-python-file>", args[0]);
        process::exit(1);
    }

    let file_path = &args[1];
    let source_code = fs::read_to_string(file_path).unwrap_or_else(|err| {
        eprintln!("Failed to read '{}': {}", file_path, err);
        process::exit(1);
    });

    let findings = scan_python_source(&source_code);
    println!("Scanning '{}' for MD5 / SHA-1 calls:", file_path);
    if findings.is_empty() {
        println!("  No MD5 or SHA-1 calls found.");
    } else {
        for f in findings {
            println!("  Found {} at line {} ({})", f.algorithm, f.line, f.indicator);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_from_import_md5() {
        let code = "from hashlib import md5\nd = md5(b'abc')\n";
        let findings = scan_python_source(code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].algorithm, "MD5");
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn detects_module_alias_and_hashlib_new() {
        let code = "\
import hashlib as h
a = h.md5(b'x')
b = h.new('sha1')
c = hashlib.new(\"md5\")
";
        let findings = scan_python_source(code);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].algorithm, "MD5");
        assert_eq!(findings[1].algorithm, "SHA-1");
        assert_eq!(findings[2].algorithm, "MD5");
    }

    #[test]
    fn ignores_comments_and_non_crypto_strings() {
        let code = "\
# md5 sha1 hashlib.new('md5')
msg = \"use md5 or sha1 in docs\"
";
        let findings = scan_python_source(code);
        assert!(findings.is_empty());
    }
}