use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[derive(Debug, Clone)]
struct KeyGenInfo {
    algorithm: String,
}

#[derive(Default)]
struct JavaScanState {
    key_generators: HashMap<String, KeyGenInfo>,
}

fn normalize_hash_name(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "md5" => Some("MD5"),
        "sha1" | "sha-1" => Some("SHA-1"),
        "sha256" | "sha-256" => Some("SHA-256"),
        _ => None,
    }
}

fn normalize_crypto_name(raw: &str) -> Option<(&'static str, &'static str)> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DES" => Some(("cipher", "DES")),
        "DES3" | "TRIPLEDES" | "3DES" | "DESEDE" => Some(("cipher", "DESede")),
        "AES" => Some(("cipher", "AES")),
        "RSA" => Some(("asymmetric", "RSA")),
        "EC" | "ECC" | "ECDSA" | "ECDH" => Some(("asymmetric", "EC")),
        _ => None,
    }
}

fn normalize_jca_algorithm(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "DESEDE" | "TRIPLEDES" | "3DES" => "DESede".to_string(),
        "SHA1WITHRSA" | "SHA-1WITHRSA" => "SHA1withRSA".to_string(),
        "ECDSA" | "EC" | "ECDH" => "EC".to_string(),
        _ => raw.trim().to_string(),
    }
}

fn parse_cipher_spec(spec: &str) -> (String, Option<String>, Option<String>) {
    let parts: Vec<&str> = spec.split('/').map(str::trim).collect();
    let alg = normalize_jca_algorithm(parts.first().copied().unwrap_or(spec));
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

fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for f in findings {
        let key = (
            f.line,
            f.category.clone(),
            f.algorithm.clone(),
            f.mode.clone(),
            f.padding.clone(),
            f.key_size,
            f.indicator.clone(),
        );
        if seen.insert(key) {
            out.push(f);
        }
    }
    out.sort_by_key(|f| f.line);
    out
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

fn py_scope_push(scopes: &mut Vec<HashMap<String, VarValue>>) {
    scopes.push(HashMap::new());
}

fn py_scope_pop(scopes: &mut Vec<HashMap<String, VarValue>>) {
    if scopes.len() > 1 {
        scopes.pop();
    }
}

fn py_set_var(scopes: &mut Vec<HashMap<String, VarValue>>, name: String, val: VarValue) {
    if let Some(top) = scopes.last_mut() {
        top.insert(name, val);
    }
}

fn py_get_var<'a>(scopes: &'a [HashMap<String, VarValue>], name: &str) -> Option<&'a VarValue> {
    for scope in scopes.iter().rev() {
        if let Some(val) = scope.get(name) {
            return Some(val);
        }
    }
    None
}

fn is_py_key_gen_call(name_or_attr: &str) -> bool {
    matches!(
        name_or_attr,
        "generate" | "generate_private_key" | "generate_rsa_private_key" | "RSA" | "DSA" | "EC"
    )
}

fn walk_python_node<'a>(
    node: Node<'a>,
    src: &[u8],
    file: &str,
    service: &str,
    hash_modules: &HashSet<String>,
    direct_hash_aliases: &HashMap<String, &'static str>,
    crypto_aliases: &HashMap<String, (&'static str, &'static str)>,
    crypto_modules: &HashSet<String>,
    keygen_aliases: &HashMap<String, &'static str>,
    scopes: &mut Vec<HashMap<String, VarValue>>,
    findings: &mut Vec<Finding>,
) {
    let is_func_scope = node.kind() == "function_definition";
    if is_func_scope {
        py_scope_push(scopes);
    }

    match node.kind() {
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
                                    py_set_var(scopes, name.to_string(), VarValue::Str(s));
                                }
                            }
                        } else if right.kind() == "integer" {
                            if let Ok(raw) = right.utf8_text(src) {
                                if let Ok(v) = raw.replace('_', "").parse::<u32>() {
                                    py_set_var(scopes, name.to_string(), VarValue::Int(v));
                                }
                            }
                        }
                    }
                }
            }
        }
        "call" => {
            let line = node.start_position().row + 1;
            if let Some(func) = node.child_by_field_name("function") {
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
                            } else if let Some(&alg) = keygen_aliases.get(name) {
                                let key_size = args.and_then(|a| extract_py_key_size(a, src, scopes, true));
                                findings.push(Finding {
                                    file: file.to_string(),
                                    service: service.to_string(),
                                    language: "python".to_string(),
                                    line,
                                    category: "asymmetric".to_string(),
                                    algorithm: alg.to_string(),
                                    mode: None,
                                    padding: None,
                                    key_size,
                                    indicator: format!("{name}(...)"),
                                });
                            } else if let Some(&(cat, alg)) = crypto_aliases.get(name) {
                                let allow_pos = is_py_key_gen_call(name);
                                let key_size =
                                    args.and_then(|a| extract_py_key_size(a, src, scopes, allow_pos));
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
                                        if let Some(algo_val) = extract_py_str(args_node, src, scopes) {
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
                            } else if crypto_modules.contains(obj) {
                                if let Some((cat, alg)) = normalize_crypto_name(attr) {
                                    let allow_pos = is_py_key_gen_call(attr);
                                    let key_size = args
                                        .and_then(|a| extract_py_key_size(a, src, scopes, allow_pos));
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
                            } else if let Some(&(cat, alg)) = crypto_aliases.get(obj) {
                                if attr == "new" {
                                    findings.push(Finding {
                                        file: file.to_string(),
                                        service: service.to_string(),
                                        language: "python".to_string(),
                                        line,
                                        category: cat.to_string(),
                                        algorithm: alg.to_string(),
                                        mode: None,
                                        padding: None,
                                        key_size: None,
                                        indicator: format!("{obj}.new(...)"),
                                    });
                                } else {
                                    let allow_pos = is_py_key_gen_call(attr);
                                    let key_size = args
                                        .and_then(|a| extract_py_key_size(a, src, scopes, allow_pos));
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
                            } else if matches!(attr, "generate_private_key" | "generate_rsa_private_key") {
                                let alg = if obj.to_ascii_lowercase().contains("ec") {
                                    "EC"
                                } else {
                                    "RSA"
                                };
                                let key_size = args.and_then(|a| extract_py_key_size(a, src, scopes, true));
                                findings.push(Finding {
                                    file: file.to_string(),
                                    service: service.to_string(),
                                    language: "python".to_string(),
                                    line,
                                    category: "asymmetric".to_string(),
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
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_python_node(
            child,
            src,
            file,
            service,
            hash_modules,
            direct_hash_aliases,
            crypto_aliases,
            crypto_modules,
            keygen_aliases,
            scopes,
            findings,
        );
    }

    if is_func_scope {
        py_scope_pop(scopes);
    }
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
    let mut crypto_modules: HashSet<String> = HashSet::new();
    let mut keygen_aliases: HashMap<String, &'static str> = HashMap::new();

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
                            if o == "algorithms" {
                                crypto_modules.insert(l.to_string());
                            } else if matches!(o, "generate_private_key" | "generate_rsa_private_key") {
                                let alg = if mod_name.to_ascii_lowercase().contains("ec") {
                                    "EC"
                                } else {
                                    "RSA"
                                };
                                keygen_aliases.insert(l.to_string(), alg);
                            } else if let Some(pair) = normalize_crypto_name(o) {
                                crypto_aliases.insert(l.to_string(), pair);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut scopes: Vec<HashMap<String, VarValue>> = vec![HashMap::new()];
    let mut findings = Vec::new();
    walk_python_node(
        tree.root_node(),
        src,
        file,
        service,
        &hash_modules,
        &direct_hash_aliases,
        &crypto_aliases,
        &crypto_modules,
        &keygen_aliases,
        &mut scopes,
        &mut findings,
    );

    deduplicate_findings(findings)
}

fn extract_py_str(
    args_node: Node,
    src: &[u8],
    scopes: &[HashMap<String, VarValue>],
) -> Option<String> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "string" {
            return unquote(child.utf8_text(src).ok()?);
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Str(s)) = py_get_var(scopes, name) {
                return Some(s.clone());
            }
        }
    }
    None
}

fn parse_py_int_node(node: Node, src: &[u8], scopes: &[HashMap<String, VarValue>]) -> Option<u32> {
    match node.kind() {
        "integer" => node.utf8_text(src).ok()?.replace('_', "").parse::<u32>().ok(),
        "identifier" => {
            let name = node.utf8_text(src).ok()?;
            if let Some(VarValue::Int(v)) = py_get_var(scopes, name) {
                Some(*v)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_py_key_size(
    args_node: Node,
    src: &[u8],
    scopes: &[HashMap<String, VarValue>],
    allow_positional_fallback: bool,
) -> Option<u32> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "keyword_argument" {
            let key = child
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .unwrap_or("");
            if key == "key_size" {
                if let Some(val) = child.child_by_field_name("value") {
                    if let Some(v) = parse_py_int_node(val, src, scopes) {
                        return Some(v);
                    }
                }
            }
        }
    }

    if !allow_positional_fallback {
        return None;
    }

    let mut c2 = args_node.walk();
    for child in args_node.children(&mut c2) {
        if let Some(v) = parse_py_int_node(child, src, scopes) {
            if v >= 64 {
                return Some(v);
            }
        }
    }
    None
}

fn java_scope_push(
    var_scopes: &mut Vec<HashMap<String, VarValue>>,
    state: &mut JavaScanState,
) {
    var_scopes.push(HashMap::new());
    state.key_generators.clear();
}

fn java_scope_pop(
    var_scopes: &mut Vec<HashMap<String, VarValue>>,
    state: &mut JavaScanState,
) {
    if var_scopes.len() > 1 {
        var_scopes.pop();
    }
    state.key_generators.clear();
}

fn java_set_var(scopes: &mut Vec<HashMap<String, VarValue>>, name: String, val: VarValue) {
    if let Some(top) = scopes.last_mut() {
        top.insert(name, val);
    }
}

fn java_get_var<'a>(scopes: &'a [HashMap<String, VarValue>], name: &str) -> Option<&'a VarValue> {
    for scope in scopes.iter().rev() {
        if let Some(val) = scope.get(name) {
            return Some(val);
        }
    }
    None
}

fn find_java_assigned_var(mut node: Node, src: &[u8]) -> Option<String> {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "variable_declarator" => {
                return parent
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(src).ok())
                    .map(|s| s.trim().to_string());
            }
            "assignment_expression" => {
                return parent
                    .child_by_field_name("left")
                    .and_then(|n| n.utf8_text(src).ok())
                    .map(|s| s.trim().to_string());
            }
            "method_declaration" | "constructor_declaration" | "class_declaration" => break,
            _ => {}
        }
        node = parent;
    }
    None
}

fn walk_java_node<'a>(
    node: Node<'a>,
    src: &[u8],
    file: &str,
    service: &str,
    var_scopes: &mut Vec<HashMap<String, VarValue>>,
    state: &mut JavaScanState,
    findings: &mut Vec<Finding>,
) {
    let is_block_scope = matches!(
        node.kind(),
        "method_declaration" | "constructor_declaration" | "block" | "constructor_body"
    );
    if is_block_scope {
        java_scope_push(var_scopes, state);
    }

    match node.kind() {
        "variable_declarator" => {
            let name = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok());
            if let (Some(name), Some(val)) = (name, node.child_by_field_name("value")) {
                match val.kind() {
                    "string_literal" => {
                        if let Ok(raw) = val.utf8_text(src) {
                            if let Some(s) = unquote(raw) {
                                java_set_var(var_scopes, name.to_string(), VarValue::Str(s));
                            }
                        }
                    }
                    "decimal_integer_literal" => {
                        if let Ok(raw) = val.utf8_text(src) {
                            if let Ok(v) = raw.replace('_', "").parse::<u32>() {
                                java_set_var(var_scopes, name.to_string(), VarValue::Int(v));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "assignment_expression" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" {
                    if let Ok(name) = left.utf8_text(src) {
                        match right.kind() {
                            "string_literal" => {
                                if let Ok(raw) = right.utf8_text(src) {
                                    if let Some(s) = unquote(raw) {
                                        java_set_var(var_scopes, name.to_string(), VarValue::Str(s));
                                    }
                                }
                            }
                            "decimal_integer_literal" => {
                                if let Ok(raw) = right.utf8_text(src) {
                                    if let Ok(v) = raw.replace('_', "").parse::<u32>() {
                                        java_set_var(var_scopes, name.to_string(), VarValue::Int(v));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        "method_invocation" => {
            let line = node.start_position().row + 1;
            let obj = node.child_by_field_name("object").and_then(|n| n.utf8_text(src).ok());
            let name = node.child_by_field_name("name").and_then(|n| n.utf8_text(src).ok());
            let args = node.child_by_field_name("arguments");

            if let (Some(obj), Some(name)) = (obj, name) {
                let receiver = obj.split('.').next_back().unwrap_or(obj);
                let is_digest = receiver == "MessageDigest";
                let is_keygen = matches!(receiver, "KeyGenerator" | "KeyPairGenerator");
                let is_cipher_like = matches!(receiver, "Signature" | "KeyAgreement" | "Cipher");

                if name == "getInstance" && (is_digest || is_keygen || is_cipher_like) {
                    let spec = args
                        .and_then(|a| extract_java_str(a, src, var_scopes))
                        .unwrap_or_default();
                    let (alg, mode, padding) = parse_cipher_spec(&spec);

                    if is_keygen {
                        if let Some(var_name) = find_java_assigned_var(node, src) {
                            state.key_generators.insert(
                                var_name,
                                KeyGenInfo {
                                    algorithm: alg.clone(),
                                },
                            );
                        }
                    }

                    findings.push(Finding {
                        file: file.to_string(),
                        service: service.to_string(),
                        language: "java".to_string(),
                        line,
                        category: if is_digest { "hash" } else { "jca" }.to_string(),
                        algorithm: alg,
                        mode,
                        padding,
                        key_size: None,
                        indicator: format!("{receiver}.getInstance(\"{spec}\")"),
                    });
                } else if name == "initialize" {
                    if let Some(info) = state.key_generators.get(receiver).cloned() {
                        if let Some(size) = args.and_then(|a| extract_java_int(a, src, var_scopes)) {
                            findings.push(Finding {
                                file: file.to_string(),
                                service: service.to_string(),
                                language: "java".to_string(),
                                line,
                                category: "key_size".to_string(),
                                algorithm: info.algorithm,
                                mode: None,
                                padding: None,
                                key_size: Some(size),
                                indicator: format!("{receiver}.initialize({size})"),
                            });
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_java_node(child, src, file, service, var_scopes, state, findings);
    }

    if is_block_scope {
        java_scope_pop(var_scopes, state);
    }
}

pub fn scan_java_source(source_code: &str, file: &str, service: &str) -> Vec<Finding> {
    let src = source_code.as_bytes();
    let mut parser = Parser::new();
    let language = tree_sitter_java::LANGUAGE.into();
    parser.set_language(&language).expect("Java grammar failed");
    let Some(tree) = parser.parse(source_code, None) else {
        return Vec::new();
    };

    let mut var_scopes: Vec<HashMap<String, VarValue>> = vec![HashMap::new()];
    let mut state = JavaScanState::default();
    let mut findings = Vec::new();

    walk_java_node(
        tree.root_node(),
        src,
        file,
        service,
        &mut var_scopes,
        &mut state,
        &mut findings,
    );

    deduplicate_findings(findings)
}

fn extract_java_str(
    args_node: Node,
    src: &[u8],
    scopes: &[HashMap<String, VarValue>],
) -> Option<String> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "string_literal" {
            return unquote(child.utf8_text(src).ok()?);
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Str(s)) = java_get_var(scopes, name) {
                return Some(s.clone());
            }
        }
    }
    None
}

fn extract_java_int(
    args_node: Node,
    src: &[u8],
    scopes: &[HashMap<String, VarValue>],
) -> Option<u32> {
    let mut c = args_node.walk();
    for child in args_node.children(&mut c) {
        if child.kind() == "decimal_integer_literal" {
            return child.utf8_text(src).ok()?.replace('_', "").parse::<u32>().ok();
        }
        if child.kind() == "identifier" {
            let name = child.utf8_text(src).ok()?;
            if let Some(VarValue::Int(v)) = java_get_var(scopes, name) {
                return Some(*v);
            }
        }
    }
    None
}

fn push_finding(
    out: &mut Vec<Finding>,
    file: &str,
    service: &str,
    language: &str,
    node: Node,
    category: &str,
    algorithm: &str,
    key_size: Option<u32>,
    indicator: String,
) {
    let line = node.start_position().row + 1;
    let finding = Finding {
        file: file.to_string(),
        service: service.to_string(),
        language: language.to_string(),
        line,
        category: category.to_string(),
        algorithm: algorithm.to_string(),
        mode: None,
        padding: None,
        key_size,
        indicator,
    };
    if !out.contains(&finding) {
        out.push(finding);
    }
}

fn collect_node_texts<'a>(node: Node<'a>, src: &[u8], out: &mut Vec<(Node<'a>, String)>) {
    if let Ok(text) = node.utf8_text(src) {
        out.push((node, text.to_string()));
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_node_texts(child, src, out);
    }
}

pub fn scan_go_source(source_code: &str, file: &str, service: &str) -> Vec<Finding> {
    let mut parser = Parser::new();
    let lang: tree_sitter::Language = tree_sitter_go::LANGUAGE.into();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source_code, None) else {
        return Vec::new();
    };

    let src = source_code.as_bytes();
    let mut nodes = Vec::new();
    collect_node_texts(tree.root_node(), src, &mut nodes);

    let mut out = Vec::new();
    for (node, text) in nodes {
        let kind = node.kind();
        if kind == "interpreted_string_literal" {
            match text.trim_matches('"') {
                "crypto/md5" => {
                    push_finding(&mut out, file, service, "go", node, "import", "MD5", None, text)
                }
                "crypto/sha1" => {
                    push_finding(&mut out, file, service, "go", node, "import", "SHA-1", None, text)
                }
                "crypto/des" => {
                    push_finding(&mut out, file, service, "go", node, "import", "DES", None, text)
                }
                "crypto/rc4" => {
                    push_finding(&mut out, file, service, "go", node, "import", "RC4", None, text)
                }
                _ => {}
            }
        } else if kind == "selector_expression" || kind == "call_expression" {
            for (needle, algo, cat) in [
                ("md5.New", "MD5", "hash"),
                ("md5.Sum", "MD5", "hash"),
                ("sha1.New", "SHA-1", "hash"),
                ("sha1.Sum", "SHA-1", "hash"),
                ("des.NewCipher", "DES", "cipher"),
                ("des.NewTripleDESCipher", "DESede", "cipher"),
                ("rc4.NewCipher", "RC4", "cipher"),
            ] {
                if text.contains(needle) {
                    push_finding(&mut out, file, service, "go", node, cat, algo, None, text.clone());
                }
            }
            if text.contains("rsa.GenerateKey") {
                for bits in [512_u32, 1024_u32] {
                    if text.contains(&bits.to_string()) {
                        push_finding(
                            &mut out,
                            file,
                            service,
                            "go",
                            node,
                            "key_size",
                            "RSA",
                            Some(bits),
                            text.clone(),
                        );
                    }
                }
            }
        }
    }
    deduplicate_findings(out)
}

pub fn scan_cpp_source(source_code: &str, file: &str, service: &str) -> Vec<Finding> {
    let mut parser = Parser::new();
    let lang: tree_sitter::Language = tree_sitter_cpp::LANGUAGE.into();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source_code, None) else {
        return Vec::new();
    };

    let src = source_code.as_bytes();
    let mut nodes = Vec::new();
    collect_node_texts(tree.root_node(), src, &mut nodes);

    let mut out = Vec::new();
    for (node, text) in nodes {
        let kind = node.kind();
        if kind == "identifier" || kind == "call_expression" {
            for (needle, algo, cat) in [
                ("EVP_md5", "MD5", "hash"),
                ("MD5_Init", "MD5", "hash"),
                ("MD5", "MD5", "hash"),
                ("EVP_sha1", "SHA-1", "hash"),
                ("SHA1_Init", "SHA-1", "hash"),
                ("SHA1", "SHA-1", "hash"),
                ("DES_ecb_encrypt", "DES", "cipher"),
                ("DES_set_key", "DES", "cipher"),
                ("RC4_set_key", "RC4", "cipher"),
            ] {
                if text == needle || (kind == "call_expression" && text.starts_with(&format!("{needle}("))) {
                    push_finding(&mut out, file, service, "cpp", node, cat, algo, None, text.clone());
                }
            }
            if kind == "call_expression" && text.contains("RSA_generate_key") {
                for bits in [512_u32, 1024_u32] {
                    if text.contains(&bits.to_string()) {
                        push_finding(
                            &mut out,
                            file,
                            service,
                            "cpp",
                            node,
                            "key_size",
                            "RSA",
                            Some(bits),
                            text.clone(),
                        );
                    }
                }
            }
        }
    }
    deduplicate_findings(out)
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
            Some("py") | Some("java") | Some("go") | Some("cc") | Some("cpp") | Some("cxx") | Some("h") | Some("hpp")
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
            Some("go") => all.extend(scan_go_source(&src, &rel, &service)),
            Some("cc") | Some("cpp") | Some("cxx") | Some("h") | Some("hpp") => {
                all.extend(scan_cpp_source(&src, &rel, &service))
            }
            _ => {}
        }
    }
    all
}

fn policy_reason(f: &Finding) -> Option<(&'static str, &'static str)> {
    let alg = f.algorithm.to_ascii_uppercase();
    if alg == "MD5" {
        return Some(("AST-MD5-01", "MD5 is collision-broken; replace with SHA-256 or SHA-3."));
    }
    if alg == "SHA-1" || alg == "SHA1WITHRSA" {
        return Some(("AST-SHA1-01", "SHA-1 is deprecated; migrate to SHA-256/SHA-3 or SHA256withRSA."));
    }
    if alg == "DES" || alg == "DESEDE" || alg == "RC4" {
        return Some(("AST-CIPHER-01", "Legacy cipher is prohibited; use AES-GCM or ChaCha20-Poly1305."));
    }
    if alg == "RSA" {
        if let Some(bits) = f.key_size {
            if bits < 2048 {
                return Some(("AST-RSA-KEY", "RSA key size < 2048 bits is weak; use >= 2048-bit or hybrid PQ/TLS."));
            }
        }
    }
    None
}

fn finding_fingerprint(f: &Finding) -> (String, String, String, Option<u32>, String) {
    (
        f.file.clone(),
        f.category.clone(),
        f.algorithm.to_ascii_uppercase(),
        f.key_size,
        f.indicator.clone(),
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <folder-or-file> [--baseline <file>] [--gate]", args[0]);
        process::exit(1);
    }

    let target = PathBuf::from(&args[1]);
    if !target.exists() {
        eprintln!("Target '{}' does not exist", target.display());
        process::exit(1);
    }

    let mut baseline_path: Option<PathBuf> = None;
    let mut gate_mode = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--baseline" if i + 1 < args.len() => {
                baseline_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--gate" => {
                gate_mode = true;
                i += 1;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                process::exit(1);
            }
        }
    }

    let findings = scan_folder(&target);
    let json = serde_json::to_string_pretty(&findings).unwrap_or_else(|_| "[]".to_string());
    let _ = fs::write("ast_findings.json", &json);

    println!("Scanned '{}' ({} findings):", target.display(), findings.len());
    for f in &findings {
        println!(
            "  [{}] {}:{} service={} alg={} mode={:?} pad={:?} key_size={:?} ({})",
            f.language, f.file, f.line, f.service, f.algorithm, f.mode, f.padding, f.key_size, f.indicator
        );
    }

    let baseline_set: HashSet<(String, String, String, Option<u32>, String)> = baseline_path
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<Vec<Finding>>(&s).ok())
        .map(|items| items.iter().map(finding_fingerprint).collect())
        .unwrap_or_default();

    let new_violations: Vec<(&Finding, &str, &str)> = findings
        .iter()
        .filter(|f| !baseline_set.contains(&finding_fingerprint(f)))
        .filter_map(|f| policy_reason(f).map(|(rule, reason)| (f, rule, reason)))
        .collect();

    if !new_violations.is_empty() {
        eprintln!("\nPOLICY GATE BLOCKED ({} new violation(s)):", new_violations.len());
        for (f, rule, reason) in &new_violations {
            eprintln!(
                "  BLOCKED [{rule}] {}:{} ({}) — {reason}",
                f.file, f.line, f.algorithm
            );
        }
        if gate_mode {
            process::exit(1);
        }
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
    fn python_key_size_kwarg_and_scope_isolation() {
        let code = "\
def f1():
    key_size = 1024
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
def f2():
    key_size = 4096
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
";
        let findings = scan_python_source(code, "auth/keys.py", "auth");
        assert!(findings.iter().any(|f| f.line == 3 && f.key_size == Some(1024)));
        assert!(findings.iter().any(|f| f.line == 6 && f.key_size == Some(4096)));
    }

    #[test]
    fn python_algorithms_module_and_sha256_and_guards() {
        let code = "\
import hashlib
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from Crypto.Cipher import DES3
hashlib.sha256(b'a')
algorithms.AES(b'0123456789abcdef')
algorithms.TripleDES(b'0123456789abcdef')
priv = generate_private_key(public_exponent=65537, key_size=1024)
DES3.new(key, 1)
";
        let findings = scan_python_source(code, "auth/algos.py", "auth");
        assert!(findings.iter().any(|f| f.algorithm == "SHA-256"));
        assert!(findings.iter().any(|f| f.algorithm == "AES"));
        assert!(findings.iter().any(|f| f.algorithm == "DESede"));
        assert!(findings.iter().any(|f| f.algorithm == "RSA" && f.key_size == Some(1024)));
        assert!(!findings.iter().any(|f| f.key_size == Some(1)));
    }

    #[test]
    fn java_get_instance_and_var_resolution() {
        let code = "\
class Demo {
    void run() throws Exception {
        int size = 1024;
        MessageDigest md = MessageDigest.getInstance(\"MD5\");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");
        kpg.initialize(size);
        db.initialize(5);
        Signature.getInstance(\"SHA1withRSA\");
        KeyAgreement.getInstance(\"ECDH\");
    }
}
";
        let findings = scan_java_source(code, "billing/Demo.java", "billing");
        assert!(findings.iter().any(|f| f.category == "hash" && f.algorithm == "MD5"));
        assert!(findings
            .iter()
            .any(|f| f.category == "key_size" && f.algorithm == "RSA" && f.key_size == Some(1024)));
        assert!(!findings.iter().any(|f| f.indicator.contains("db.initialize")));
        assert!(findings.iter().any(|f| f.algorithm == "SHA1withRSA"));
        assert!(findings.iter().any(|f| f.algorithm == "EC"));
    }

    #[test]
    fn java_cross_method_scope_isolation() {
        let code = "\
class Multi {
    void m1() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");
        kpg.initialize(1024);
    }
    void m2() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"EC\");
        kpg.initialize(256);
    }
}
";
        let findings = scan_java_source(code, "billing/Multi.java", "billing");
        assert!(findings.iter().any(|f| f.line == 4 && f.algorithm == "RSA" && f.key_size == Some(1024)));
        assert!(findings.iter().any(|f| f.line == 8 && f.algorithm == "EC" && f.key_size == Some(256)));
    }

    #[test]
    fn ignores_comments_and_non_crypto_strings() {
        let py = "# md5 AES RSA KeyGenerator.getInstance\nmsg = \"DES/ECB/PKCS5Padding\"\n";
        let java = "// Signature.getInstance(\"MD5\")\n/* KeyAgreement.getInstance(\"DH\") */\nString note = \"hello\";\n";
        assert!(scan_python_source(py, "a.py", "svc").is_empty());
        assert!(scan_java_source(java, "A.java", "svc").is_empty());
    }

    #[test]
    fn go_and_cpp_detection() {
        let go_code = "package main\nimport \"crypto/md5\"\nfunc main() { _ = md5.New() }\n";
        let cpp_code = "void f() { const EVP_MD *m = EVP_md5(); RSA_generate_key(1024, 65537, 0, 0); }\n";
        let go_findings = scan_go_source(go_code, "net/main.go", "net");
        let cpp_findings = scan_cpp_source(cpp_code, "tls/ctx.cpp", "tls");
        assert!(go_findings.iter().any(|f| f.algorithm == "MD5"));
        assert!(cpp_findings.iter().any(|f| f.algorithm == "MD5"));
        assert!(cpp_findings.iter().any(|f| f.key_size == Some(1024)));
    }
}