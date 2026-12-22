use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub file: String,
    pub service: String,
    pub language: String,
    pub line: usize,
    pub category: String,
    pub algorithm: String,
    pub mode: Option<String>,
    pub padding: Option<String>,
    pub key_size: Option<u32>,
    pub indicator: String,
}

#[derive(Debug, Clone)]
enum VarValue {
    Str(String),
    Int(u32),
}

fn normalize_hash_name(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "md5" => Some("MD5"),
        "sha1" | "sha-1" => Some("SHA-1"),
        _ => None,
    }
}

fn normalize_crypto_name(raw: &str) -> Option<(&'static str, &'static str)> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DES" => Some(("cipher", "DES")),
        "DES3" | "TRIPLEDES" | "3DES" => Some(("cipher", "3DES")),
        "AES" => Some(("cipher", "AES")),
        "RSA" => Some(("asymmetric", "RSA")),
        "EC" | "ECC" | "ECDSA" | "ECDH" => Some(("asymmetric", "EC")),
        _ => None,
    }
}

fn parse_cipher_spec(spec: &str) -> (String, Option<String>, Option<String>) {
    let parts: Vec<&str> = spec.split('/').map(str::trim).collect();
    let alg = parts.first().copied().unwrap_or(spec).to_string();
    let mode = parts.get(1).filter(|s| !s.is_empty()).map(|s| s.to_string());
    let padding = parts.get(2).filter(|s| !s.is_empty()).map(|s| s.to_string());
    (alg, mode, padding)
}

fn unquote(raw: &str) -> Option<String> {
    let t = raw.trim();
    for prefix in [
        "r\"", "R\"", "u\"", "U\"", "f\"", "F\"", "b\"", "B\"",
        "r'", "R'", "u'", "U'", "f'", "F'", "b'", "B'",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            let quote = &prefix[prefix.len() - 1..];
            return rest.strip_suffix(quote).map(str::to_string);
        }
    }
    if t.len() >= 2 {
        let first = t.chars().next()?;
        let last = t.chars().last()?;
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            return Some(t[1..t.len() - 1].to_string());
        }
    }
    None
}

fn collect_nodes<'a>(root: Node<'a>, out: &mut Vec<Node<'a>>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        out.push(node);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn resolve_service_name(target: &Path, file: &Path) -> String {
    if target.is_dir() {
        if let Ok(rel) = file.strip_prefix(target) {
            let mut comps = rel.components();
            if let (Some(first), Some(_)) = (comps.next(), comps.next()) {
                return first.as_os_str().to_string_lossy().to_string();
            }
        }
        return target
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".to_string());
    }
    file.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub fn scan_python_source(source_code: &str, file: &str, service: &str) -> Vec<Finding> {
    let src = source_code.as_bytes();
    let mut parser = Parser::new();
    let language = tree_sitter_python::LANGUAGE.into();
    parser.set_language(&language).expect("Python grammar failed");
    let Some(tree) = parser.parse(source_code, None) else {
        return Vec::new();
    };

    let mut nodes = Vec::new();
    collect_nodes(tree.root_node(), &mut nodes);

    let mut hash_modules: HashSet<String> = HashSet::from(["hashlib".to_string()]);
    let mut direct_hash_aliases: HashMap<String, &'static str> = HashMap::new();
    let mut crypto_aliases: HashMap<String, (&'static str, &'static str)> = HashMap::new();
    let mut vars: HashMap<String, VarValue> = HashMap::new();

    for node in &nodes {
        match node.kind() {
            "import_statement" => {
                let mut c = node.walk();
                for child in node.children(&mut c) {
                    if child.kind() == "aliased_import" {
                        if let (Some(n), Some(a)) = (
                            child.child_by_field_name("name"),
                            child.child_by_field_name("alias"),
                        ) {
                            if let (Ok(nt), Ok(at)) = (n.utf8_text(src), a.utf8_text(src)) {
                                if nt == "hashlib" {
                                    hash_modules.insert(at.to_string());
                                }
                            }
                        }
                    }
                }
            }
            "import_from_statement" => {
                let mod_name = node
                    .child_by_field_name("module_name")
                    .and_then(|m| m.utf8_text(src).ok())
                    .unwrap_or("");
                let mut c = node.walk();
                for child in node.children(&mut c) {
                    let (orig, local) = match child.kind() {
                        "dotted_name" => {
                            let t = child.utf8_text(src).ok();
                            (t, t)
                        }
                        "aliased_import" => (
                            child
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(src).ok()),
                            child
                                .child_by_field_name("alias")
                                .and_then(|a| a.utf8_text(src).ok()),
                        ),
                        _ => (None, None),
                    };
                    if let (Some(o), Some(l)) = (orig, local) {
                        if mod_name == "hashlib" {
                            if let Some(alg) = normalize_hash_name(o) {
                                direct_hash_aliases.insert(l.to_string(), alg);
                            }
                        } else if mod_name.starts_with("cryptography")
                            || mod_name.starts_with("Crypto")
                        {
                            if let Some(pair) = normalize_crypto_name(o) {
                                crypto_aliases.insert(l.to_string(), pair);
                            }
                        }
                    }
                }
            }
            "assignment" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    if left.kind() == "identifier" {
                        if let Ok(name) = left.utf8_text(src) {
                            if right.kind() == "string" {
                                if let Ok(raw) = right.utf8_text(src) {
                                    if let Some(s) = unquote(raw) {
                                        vars.insert(name.to_string(), VarValue::Str(s));
                                    }
                                }
                            } else if right.kind() == "integer" {
                                if let Ok(raw) = right.utf8_text(src) {
                                    if let Ok(v) = raw.replace('_', "").parse::<u32>() {
                                        vars.insert(name.to_string(), VarValue::Int(v));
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

    let mut findings = Vec::new();
    for node in nodes {
        if node.kind() != "call" {
            continue;
        }
        let line = node.start_position().row + 1;
        let Some(func) = node.child_by_field_name("function") else {
            continue;
        };
        let args = node.child_by_field_name("arguments");

        match func.kind() {
            "identifier" => {
                if let Ok(name) = func.utf8_text(src) {
                    if let Some(&alg) = direct_hash_aliases.get(name) {
                        findings.push(Finding {
                            file: file.to_string(),
                            service: service.to_string(),
                            language: "python".to_string(),
                            line,
                            category: "hash".to_string(),
                            algorithm: alg.to_string(),
                            mode: None,
                            padding: None,
                            key_size: None,
                            indicator: format!("{name}(...)"),
                        });
                    } else if let Some(&(cat, alg)) = crypto_aliases.get(name) {
                        let key_size = args.and_then(|a| extract_py_int(a, src, &vars));
                        findings.push(Finding {
                            file: file.to_string(),
                            service: service.to_string(),
                            language: "python".to_string(),
                            line,
                            category: cat.to_string(),
                            algorithm: alg.to_string(),
                            mode: None,
                            padding: None,
                            key_size,
                            indicator: format!("{name}(...)"),
                        });
                    }
                }
            }
            "attribute" => {
                let obj = func.child_by_field_name("object").and_then(|n| n.utf8_text(src).ok());
                let attr = func
                    .child_by_field_name("attribute")
                    .and_then(|n| n.utf8_text(src).ok());
                if let (Some(obj), Some(attr)) = (obj, attr) {
                    if hash_modules.contains(obj) {
                        if let Some(alg) = normalize_hash_name(attr) {
                            findings.push(Finding {
                                file: file.to_string(),
                                service: service.to_string(),
                                language: "python".to_string(),
                                line,
                                category: "hash".to_string(),
                                algorithm: alg.to_string(),
                                mode: None,
                                padding: None,
                                key_size: None,
                                indicator: format!("{obj}.{attr}(...)"),
                            });
                        } else if attr == "new" {
                            if let Some(args_node) = args {
                                if let Some(algo_val) = extract_py_str(args_node, src, &vars) {
                                    if let Some(alg) = normalize_hash_name(&algo_val) {
                                        findings.push(Finding {
                                            file: file.to_string(),
                                            service: service.to_string(),
                                            language: "python".to_string(),
                                            line,
                                            category: "hash".to_string(),
                                            algorithm: alg.to_string(),
                                            mode: None,
                                            padding: None,
                                            key_size: None,
                                            indicator: format!("{obj}.new(\"{algo_val}\")"),
                                        });
                                    }
                                }
                            }
                        }
                    } else if let Some(&(cat, alg)) = crypto_aliases.get(obj) {
                        let key_size = args.and_then(|a| extract_py_int(a, src, &vars));
                        findings.push(Finding {
                            file: file.to_string(),
                            service: service.to_string(),
                            language: "python".to_string(),
                            line,
                            category: cat.to_string(),
                            algorithm: alg.to_string(),
                            mode: None,
                            padding: None,
                            key_size,
                            indicator: format!("{obj}.{attr}(...)"),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    findings.sort_by_key(|f| f.line);
    findings
}

fn extract_py_str(args_node: Node, src: &[u8], vars: &HashMap<String, VarValue>) -> Option<String> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "string" {
            return unquote(child.utf8_text(src).ok()?);
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Str(s)) = vars.get(name) {
                return Some(s.clone());
            }
        }
    }
    None
}

fn extract_py_int(args_node: Node, src: &[u8], vars: &HashMap<String, VarValue>) -> Option<u32> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "integer" {
            return child.utf8_text(src).ok()?.replace('_', "").parse::<u32>().ok();
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Int(v)) = vars.get(name) {
                return Some(*v);
            }
        }
    }
    None
}

pub fn scan_java_source(source_code: &str, file: &str, service: &str) -> Vec<Finding> {
    let src = source_code.as_bytes();
    let mut parser = Parser::new();
    let language = tree_sitter_java::LANGUAGE.into();
    parser.set_language(&language).expect("Java grammar failed");
    let Some(tree) = parser.parse(source_code, None) else {
        return Vec::new();
    };

    let mut nodes = Vec::new();
    collect_nodes(tree.root_node(), &mut nodes);

    let mut vars: HashMap<String, VarValue> = HashMap::new();
    for node in &nodes {
        if node.kind() == "variable_declarator" {
            let name = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok());
            if let (Some(name), Some(val)) = (name, node.child_by_field_name("value")) {
                match val.kind() {
                    "string_literal" => {
                        if let Ok(raw) = val.utf8_text(src) {
                            if let Some(s) = unquote(raw) {
                                vars.insert(name.to_string(), VarValue::Str(s));
                            }
                        }
                    }
                    "decimal_integer_literal" => {
                        if let Ok(raw) = val.utf8_text(src) {
                            if let Ok(v) = raw.replace('_', "").parse::<u32>() {
                                vars.insert(name.to_string(), VarValue::Int(v));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut findings = Vec::new();
    for node in nodes {
        if node.kind() != "method_invocation" {
            continue;
        }
        let line = node.start_position().row + 1;
        let obj = node.child_by_field_name("object").and_then(|n| n.utf8_text(src).ok());
        let name = node.child_by_field_name("name").and_then(|n| n.utf8_text(src).ok());
        let args = node.child_by_field_name("arguments");

        if let (Some(obj), Some(name)) = (obj, name) {
            if name == "getInstance"
                && matches!(obj, "Signature" | "KeyAgreement" | "KeyGenerator" | "Cipher")
            {
                let spec = args
                    .and_then(|a| extract_java_str(a, src, &vars))
                    .unwrap_or_default();
                let (alg, mode, padding) = parse_cipher_spec(&spec);
                findings.push(Finding {
                    file: file.to_string(),
                    service: service.to_string(),
                    language: "java".to_string(),
                    line,
                    category: "jca".to_string(),
                    algorithm: alg,
                    mode,
                    padding,
                    key_size: None,
                    indicator: format!("{obj}.getInstance(\"{spec}\")"),
                });
            } else if name == "initialize" {
                if let Some(size) = args.and_then(|a| extract_java_int(a, src, &vars)) {
                    findings.push(Finding {
                        file: file.to_string(),
                        service: service.to_string(),
                        language: "java".to_string(),
                        line,
                        category: "key_size".to_string(),
                        algorithm: "KEYGEN".to_string(),
                        mode: None,
                        padding: None,
                        key_size: Some(size),
                        indicator: format!("{obj}.initialize({size})"),
                    });
                }
            }
        }
    }

    findings.sort_by_key(|f| f.line);
    findings
}

fn extract_java_str(args_node: Node, src: &[u8], vars: &HashMap<String, VarValue>) -> Option<String> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "string_literal" {
            return unquote(child.utf8_text(src).ok()?);
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Str(s)) = vars.get(name) {
                return Some(s.clone());
            }
        }
    }
    None
}

fn extract_java_int(args_node: Node, src: &[u8], vars: &HashMap<String, VarValue>) -> Option<u32> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "decimal_integer_literal" {
            return child.utf8_text(src).ok()?.replace('_', "").parse::<u32>().ok();
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Int(v)) = vars.get(name) {
                return Some(*v);
            }
        }
    }
    None
}

fn collect_source_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_source_files(&p, out);
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("py") | Some("java")
        ) {
            out.push(p);
        }
    }
}

pub fn scan_folder(target: &Path) -> Vec<Finding> {
    let mut files = Vec::new();
    collect_source_files(target, &mut files);
    files.sort();

    let mut all = Vec::new();
    for file in files {
        let Ok(src) = fs::read_to_string(&file) else {
            continue;
        };
        let service = resolve_service_name(target, &file);
        let rel = file.to_string_lossy().to_string();
        match file.extension().and_then(|e| e.to_str()) {
            Some("py") => all.extend(scan_python_source(&src, &rel, &service)),
            Some("java") => all.extend(scan_java_source(&src, &rel, &service)),
            _ => {}
        }
    }
    all
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <folder-or-file>", args[0]);
        process::exit(1);
    }

    let target = PathBuf::from(&args[1]);
    if !target.exists() {
        eprintln!("Target '{}' does not exist", target.display());
        process::exit(1);
    }

    let findings = scan_folder(&target);
    let json = serde_json::to_string_pretty(&findings).unwrap_or_else(|_| "[]".to_string());
    let _ = fs::write("ast_findings.json", &json);

    println!("Scanned '{}' ({} findings):", target.display(), findings.len());
    for f in findings {
        println!(
            "  [{}] {}:{} service={} alg={} mode={:?} pad={:?} key_size={:?} ({})",
            f.language, f.file, f.line, f.service, f.algorithm, f.mode, f.padding, f.key_size, f.indicator
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_aliases_and_crypto() {
        let code = "\
import hashlib as h
from hashlib import md5
from cryptography.hazmat.primitives.ciphers.algorithms import AES, TripleDES
from Crypto.PublicKey import RSA, ECC
h.md5(b'a')
h.new('sha1')
md5(b'b')
AES(128)
RSA.generate(2048)
";
        let findings = scan_python_source(code, "auth/crypto.py", "auth");
        assert!(findings.iter().any(|f| f.algorithm == "MD5"));
        assert!(findings.iter().any(|f| f.algorithm == "SHA-1"));
        assert!(findings.iter().any(|f| f.algorithm == "AES"));
        assert!(findings.iter().any(|f| f.algorithm == "RSA"));
    }

    #[test]
    fn java_get_instance_and_var_resolution() {
        let code = "\
class Demo {
    void run() throws Exception {
        int size = 1024;
        KeyGenerator kpg = KeyGenerator.getInstance(\"DES/ECB/PKCS5Padding\");
        kpg.initialize(size);
        Signature.getInstance(\"SHA256withRSA\");
        KeyAgreement.getInstance(\"ECDH\");
    }
}
";
        let findings = scan_java_source(code, "billing/Demo.java", "billing");
        let des = findings.iter().find(|f| f.algorithm == "DES").expect("DES");
        assert_eq!(des.mode.as_deref(), Some("ECB"));
        assert_eq!(des.padding.as_deref(), Some("PKCS5Padding"));
        assert_eq!(des.service, "billing");
        assert!(findings.iter().any(|f| f.key_size == Some(1024)));
    }

    #[test]
    fn ignores_comments_and_non_crypto_strings() {
        let py = "# md5 AES RSA KeyGenerator.getInstance\nmsg = \"DES/ECB/PKCS5Padding\"\n";
        let java = "// Signature.getInstance(\"MD5\")\n/* KeyAgreement.getInstance(\"DH\") */\nString note = \"hello\";\n";
        assert!(scan_python_source(py, "a.py", "svc").is_empty());
        assert!(scan_java_source(java, "A.java", "svc").is_empty());
    }
}