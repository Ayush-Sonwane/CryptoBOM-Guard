use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use tree_sitter::{Node, Parser};

/// Frozen 6-field team finding format shared with tls-sniffer and binary-scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub source: String,
    pub algorithm: String,
    pub key_size: Option<u32>,
    pub location: String,
    pub service: Option<String>,
    pub confidence: String,
}

#[derive(Default)]
struct ImportState {
    /// Local names bound to Python modules (e.g. `hl` -> `hashlib`, `aes` -> `Crypto.Cipher.AES`).
    module_aliases: HashMap<String, String>,
    /// Local names bound to imported symbols (e.g. `md5` -> `hashlib.md5`).
    symbol_aliases: HashMap<String, String>,
}

/// Normalize Python hashlib algorithm names to canonical team names.
fn canonical_hash_algorithm(name: &str) -> Option<&'static str> {
    let cleaned = name.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match cleaned.as_str() {
        "md5" => Some("MD5"),
        "sha1" | "sha" => Some("SHA-1"),
        "sha256" => Some("SHA-256"),
        "sha384" => Some("SHA-384"),
        "sha512" => Some("SHA-512"),
        _ => None,
    }
}

/// Normalize a path string to forward slashes for consistent cross-platform locations.
fn normalize_location(path: &Path, line: usize) -> String {
    let display = path.to_string_lossy().replace('\\', "/");
    format!("{}:{}", display, line)
}

/// Map a resolved dotted symbol path to `(algorithm, key_size, confidence)`.
fn classify_crypto_symbol(
    full: &str,
    args: Option<Node>,
    source: &[u8],
) -> Option<(&'static str, Option<u32>, &'static str)> {
    // Normalize PyCryptodome namespace aliases (`Cryptodome.*` -> `Crypto.*`).
    let normalized = full
        .strip_prefix("Cryptodome.")
        .map(|rest| format!("Crypto.{}", rest))
        .unwrap_or_else(|| full.to_string());
    let f = normalized.as_str();

    // --- hashlib ---
    if let Some(rest) = f.strip_prefix("hashlib.") {
        if rest == "new" {
            let alg_arg = extract_hashlib_new_arg(args?, source)?;
            let alg = canonical_hash_algorithm(&alg_arg)?;
            return Some((alg, None, "high"));
        }
        let alg = canonical_hash_algorithm(rest)?;
        return Some((alg, None, "high"));
    }

    // --- PyCryptodome / PyCrypto ciphers ---
    if let Some(rest) = f.strip_prefix("Crypto.Cipher.") {
        let base = rest.split('.').next().unwrap_or(rest);
        return match base {
            "DES" => Some(("DES", Some(56), "high")),
            "DES3" => Some(("3DES", Some(168), "high")),
            "ARC4" => Some(("RC4", None, "high")),
            "AES" => Some(("AES", None, "high")),
            "ChaCha20" | "ChaCha20_Poly1305" => Some(("CHACHA20", Some(256), "high")),
            _ => None,
        };
    }

    // --- PyCryptodome / PyCrypto hashes ---
    if let Some(rest) = f.strip_prefix("Crypto.Hash.") {
        let base = rest.split('.').next().unwrap_or(rest);
        let alg = canonical_hash_algorithm(base)?;
        return Some((alg, None, "high"));
    }

    // --- PyCryptodome / PyCrypto public keys ---
    if let Some(rest) = f.strip_prefix("Crypto.PublicKey.") {
        return match rest {
            "RSA.generate" => {
                let bits = args.and_then(|a| extract_int_arg(a, source, "bits", 0));
                Some(("RSA", bits, "high"))
            }
            "RSA.import_key" | "RSA.importKey" => Some(("RSA", None, "medium")),
            "ECC.generate" => {
                let curve = args
                    .and_then(|a| extract_string_arg(a, source, "curve", 0))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if curve.contains("ed25519") {
                    Some(("Ed25519", Some(256), "high"))
                } else {
                    Some(("ECDSA", curve_bit_size(&curve), "high"))
                }
            }
            _ => None,
        };
    }

    // --- cryptography.hazmat hashes ---
    if let Some(rest) = f.strip_prefix("cryptography.hazmat.primitives.hashes.") {
        let alg = canonical_hash_algorithm(rest)?;
        return Some((alg, None, "high"));
    }

    // --- cryptography.hazmat ciphers ---
    if let Some(rest) = f.strip_prefix("cryptography.hazmat.primitives.ciphers.algorithms.") {
        return match rest {
            "AES" => Some(("AES", None, "high")),
            "AES128" => Some(("AES", Some(128), "high")),
            "AES256" => Some(("AES", Some(256), "high")),
            "TripleDES" => Some(("3DES", Some(168), "high")),
            "ARC4" => Some(("RC4", None, "high")),
            "ChaCha20" => Some(("CHACHA20", Some(256), "high")),
            _ => None,
        };
    }

    // --- cryptography.hazmat asymmetric ---
    match f {
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key" => {
            let bits = args.and_then(|a| extract_int_arg(a, source, "key_size", 1));
            return Some(("RSA", bits, "high"));
        }
        "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key" => {
            return Some(("ECDSA", None, "high"));
        }
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate" => {
            return Some(("Ed25519", Some(256), "high"));
        }
        _ => {}
    }

    // --- Python ssl legacy protocol constants ---
    match f {
        "ssl.PROTOCOL_TLSv1" | "ssl.TLSVersion.TLSv1" => Some(("TLSv1.0", None, "high")),
        "ssl.PROTOCOL_TLSv1_1" | "ssl.TLSVersion.TLSv1_1" => Some(("TLSv1.1", None, "high")),
        "ssl.PROTOCOL_TLSv1_2" | "ssl.TLSVersion.TLSv1_2" => Some(("TLSv1.2", None, "high")),
        "ssl.TLSVersion.TLSv1_3" => Some(("TLSv1.3", None, "high")),
        _ => None,
    }
}

fn curve_bit_size(curve: &str) -> Option<u32> {
    if curve.contains("256") || curve.contains("p-256") || curve.contains("prime256") {
        Some(256)
    } else if curve.contains("384") {
        Some(384)
    } else if curve.contains("521") {
        Some(521)
    } else {
        None
    }
}

/// Extract unquoted text from a Python string literal AST node.
/// Returns `None` for non-literal expressions (e.g., variables or f-strings with expressions).
fn extract_string_literal(node: Node, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if child.kind() == "interpolation" {
                return None;
            }
        }
    }
    let mut parts = Vec::new();
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if child.kind() == "string_content" {
                parts.push(child.utf8_text(source).ok()?);
            }
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.concat())
}

fn extract_int_literal(node: Node, source: &[u8]) -> Option<u32> {
    if node.kind() != "integer" {
        return None;
    }
    let raw = node.utf8_text(source).ok()?.replace('_', "");
    raw.parse::<u32>().ok()
}

fn extract_string_arg(args_node: Node, source: &[u8], kw: &str, pos: usize) -> Option<String> {
    let mut positional_idx = 0;
    for i in 0..args_node.named_child_count() {
        let arg = args_node.named_child(i)?;
        if arg.kind() == "keyword_argument" {
            let key = arg.child_by_field_name("name")?.utf8_text(source).ok()?;
            if key == kw {
                let val = arg.child_by_field_name("value")?;
                return extract_string_literal(val, source);
            }
        } else {
            if positional_idx == pos {
                return extract_string_literal(arg, source);
            }
            positional_idx += 1;
        }
    }
    None
}

fn extract_int_arg(args_node: Node, source: &[u8], kw: &str, pos: usize) -> Option<u32> {
    let mut positional_idx = 0;
    for i in 0..args_node.named_child_count() {
        let arg = args_node.named_child(i)?;
        if arg.kind() == "keyword_argument" {
            let key = arg.child_by_field_name("name")?.utf8_text(source).ok()?;
            if key == kw {
                let val = arg.child_by_field_name("value")?;
                return extract_int_literal(val, source);
            }
        } else {
            if positional_idx == pos {
                return extract_int_literal(arg, source);
            }
            positional_idx += 1;
        }
    }
    None
}

/// Extract the algorithm string from the first argument (or `name=...`) of `hashlib.new(...)`.
fn extract_hashlib_new_arg(args_node: Node, source: &[u8]) -> Option<String> {
    extract_string_arg(args_node, source, "name", 0)
}

/// Resolve an identifier or dotted attribute expression through collected imports.
fn resolve_expr(node: Node, source: &[u8], imports: &ImportState) -> Option<String> {
    match node.kind() {
        "identifier" => {
            let name = node.utf8_text(source).ok()?;
            if let Some(full) = imports.symbol_aliases.get(name) {
                return Some(full.clone());
            }
            if let Some(full) = imports.module_aliases.get(name) {
                return Some(full.clone());
            }
            Some(name.to_string())
        }
        "attribute" => {
            let obj = node.child_by_field_name("object")?;
            let attr = node
                .child_by_field_name("attribute")?
                .utf8_text(source)
                .ok()?;
            let resolved_obj = resolve_expr(obj, source, imports)?;
            Some(format!("{}.{}", resolved_obj, attr))
        }
        _ => None,
    }
}

/// First pass: collect `import ... [as ...]` and `from ... import ... [as ...]`.
fn collect_imports(node: Node, source: &[u8], imports: &mut ImportState) {
    match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for name_node in node.children_by_field_name("name", &mut cursor) {
                match name_node.kind() {
                    "dotted_name" => {
                        if let Ok(full) = name_node.utf8_text(source) {
                            imports
                                .module_aliases
                                .insert(full.to_string(), full.to_string());
                        }
                    }
                    "aliased_import" => {
                        let orig = name_node
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(source).ok());
                        let alias = name_node
                            .child_by_field_name("alias")
                            .and_then(|n| n.utf8_text(source).ok());
                        if let (Some(orig_name), Some(alias_name)) = (orig, alias) {
                            imports
                                .module_aliases
                                .insert(alias_name.to_string(), orig_name.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        "import_from_statement" => {
            let module = node
                .child_by_field_name("module_name")
                .and_then(|n| n.utf8_text(source).ok());
            if let Some(mod_name) = module {
                let mut cursor = node.walk();
                for name_node in node.children_by_field_name("name", &mut cursor) {
                    let (orig, local) = match name_node.kind() {
                        "dotted_name" => {
                            let n = name_node.utf8_text(source).ok();
                            (n, n)
                        }
                        "aliased_import" => (
                            name_node
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(source).ok()),
                            name_node
                                .child_by_field_name("alias")
                                .and_then(|n| n.utf8_text(source).ok()),
                        ),
                        _ => (None, None),
                    };
                    if let (Some(orig_name), Some(local_name)) = (orig, local) {
                        imports.symbol_aliases.insert(
                            local_name.to_string(),
                            format!("{}.{}", mod_name, orig_name),
                        );
                    }
                }
            }
        }
        _ => {}
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            collect_imports(child, source, imports);
        }
    }
}

fn push_finding(
    seen: &mut HashSet<(String, Option<u32>, String)>,
    findings: &mut Vec<Finding>,
    algorithm: &str,
    key_size: Option<u32>,
    location: String,
    confidence: &str,
) {
    let key = (algorithm.to_string(), key_size, location.clone());
    if seen.insert(key) {
        findings.push(Finding {
            source: "ast".to_string(),
            algorithm: algorithm.to_string(),
            key_size,
            location,
            service: None,
            confidence: confidence.to_string(),
        });
    }
}

/// Second pass: walk AST calls and legacy `ssl.*` protocol attributes.
fn collect_findings(
    node: Node,
    source: &[u8],
    file_path: &Path,
    imports: &ImportState,
    seen: &mut HashSet<(String, Option<u32>, String)>,
    findings: &mut Vec<Finding>,
) {
    if node.kind() == "call" {
        if let (Some(func), Some(args)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            if let Some(resolved) = resolve_expr(func, source, imports) {
                if let Some((alg, key_size, conf)) =
                    classify_crypto_symbol(&resolved, Some(args), source)
                {
                    let line = func.start_position().row + 1;
                    push_finding(
                        seen,
                        findings,
                        alg,
                        key_size,
                        normalize_location(file_path, line),
                        conf,
                    );
                }
            }
        }
    } else if node.kind() == "attribute" {
        // Detect standalone ssl protocol constants (e.g. `ssl.PROTOCOL_TLSv1`).
        let is_call_callee = node
            .parent()
            .map(|p| p.kind() == "call" && p.child_by_field_name("function") == Some(node))
            .unwrap_or(false);
        let is_attr_base = node
            .parent()
            .map(|p| p.kind() == "attribute")
            .unwrap_or(false);
        if !is_call_callee && !is_attr_base {
            if let Some(resolved) = resolve_expr(node, source, imports) {
                if resolved.starts_with("ssl.") {
                    if let Some((alg, key_size, conf)) =
                        classify_crypto_symbol(&resolved, None, source)
                    {
                        let line = node.start_position().row + 1;
                        push_finding(
                            seen,
                            findings,
                            alg,
                            key_size,
                            normalize_location(file_path, line),
                            conf,
                        );
                    }
                }
            }
        }
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            collect_findings(child, source, file_path, imports, seen, findings);
        }
    }
}

/// Scan a single Python source string and return deduplicated findings.
pub fn scan_python_source(source_code: &str, file_path: &Path) -> Result<Vec<Finding>, String> {
    let mut parser = Parser::new();
    let language = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&language)
        .map_err(|e| format!("failed to load Python grammar: {}", e))?;

    let tree = parser
        .parse(source_code, None)
        .ok_or_else(|| format!("tree-sitter failed to parse '{}'", file_path.display()))?;

    let mut imports = ImportState::default();
    // Always recognize bare `hashlib.*` and `ssl.*` calls even in snippets without imports.
    imports
        .module_aliases
        .insert("hashlib".to_string(), "hashlib".to_string());
    imports
        .module_aliases
        .insert("ssl".to_string(), "ssl".to_string());

    let src_bytes = source_code.as_bytes();
    collect_imports(tree.root_node(), src_bytes, &mut imports);

    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    collect_findings(
        tree.root_node(),
        src_bytes,
        file_path,
        &imports,
        &mut seen,
        &mut findings,
    );

    Ok(findings)
}

/// Collect Python files recursively from a file or directory path.
fn collect_python_files(target: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if target.is_file() {
        out.push(target.to_path_buf());
        return Ok(());
    }
    if !target.is_dir() {
        return Err(format!("path '{}' does not exist", target.display()));
    }

    let entries = fs::read_dir(target)
        .map_err(|e| format!("failed to read directory '{}': {}", target.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read directory entry: {}", e))?;
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(
                name,
                ".git" | "target" | "__pycache__" | ".venv" | "node_modules"
            ) {
                continue;
            }
            collect_python_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("py") {
            out.push(path);
        }
    }
    Ok(())
}

/// Scan a file or directory and return all findings sorted deterministically.
pub fn scan_path(target: &Path) -> Result<Vec<Finding>, String> {
    let mut files = Vec::new();
    collect_python_files(target, &mut files)?;
    files.sort();

    let mut all_findings = Vec::new();
    for file in files {
        let source_code = match fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("warning: skipping '{}': {}", file.display(), err);
                continue;
            }
        };
        let display_path = if target.is_dir() {
            file.strip_prefix(target).unwrap_or(&file)
        } else {
            &file
        };
        match scan_python_source(&source_code, display_path) {
            Ok(mut f) => all_findings.append(&mut f),
            Err(err) => eprintln!("warning: skipping '{}': {}", file.display(), err),
        }
    }

    all_findings.sort_by(|a, b| {
        (&a.location, &a.algorithm, a.key_size).cmp(&(&b.location, &b.algorithm, b.key_size))
    });
    Ok(all_findings)
}

fn parse_args(args: &[String]) -> Result<(PathBuf, Option<PathBuf>), String> {
    let mut target: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                if i >= args.len() {
                    return Err(format!("flag {} requires an output path", args[i - 1]));
                }
                output = Some(PathBuf::from(&args[i]));
            }
            arg if arg.starts_with("-o=") => {
                output = Some(PathBuf::from(&arg[3..]));
            }
            arg if arg.starts_with("--output=") => {
                output = Some(PathBuf::from(&arg[9..]));
            }
            arg if arg.starts_with('-') => {
                return Err(format!("unknown flag '{}'", arg));
            }
            arg => {
                if target.is_some() {
                    return Err(format!("unexpected extra argument '{}'", arg));
                }
                target = Some(PathBuf::from(arg));
            }
        }
        i += 1;
    }

    let target = target.ok_or_else(|| {
        format!(
            "Usage: {} <file-or-directory> [-o ast_findings.json]",
            args.first().map(String::as_str).unwrap_or("ast-scanner")
        )
    })?;

    Ok((target, output))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let (target, output_path) = match parse_args(&args) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{}", err);
            process::exit(1);
        }
    };

    let findings = match scan_path(&target) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("error: {}", err);
            process::exit(1);
        }
    };

    let json = match serde_json::to_string_pretty(&findings) {
        Ok(s) => format!("{}\n", s),
        Err(err) => {
            eprintln!("error serializing findings: {}", err);
            process::exit(1);
        }
    };

    if let Some(out_path) = output_path {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(err) = fs::create_dir_all(parent) {
                    eprintln!("error creating '{}': {}", parent.display(), err);
                    process::exit(1);
                }
            }
        }
        if let Err(err) = fs::write(&out_path, &json) {
            eprintln!("error writing '{}': {}", out_path.display(), err);
            process::exit(1);
        }
        eprintln!(
            "wrote {} finding(s) to {}",
            findings.len(),
            out_path.display()
        );
    } else {
        print!("{}", json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("ast_scanner_test_{}_{}", label, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_hashlib_direct_calls_and_ignores_comments() {
        let code = r#"
import hashlib

# hashlib.md5("ignored comment")
def make_hashes(data):
    h1 = hashlib.md5(data.encode()).hexdigest()
    h2 = hashlib.sha1(data.encode()).hexdigest()
    h3 = hashlib.sha256(data.encode()).hexdigest()
    return h1, h2, h3
"#;
        let got = scan_python_source(code, Path::new("sample.py")).unwrap();
        assert_eq!(got.len(), 3, "got findings: {:?}", got);
        assert_eq!(got[0].algorithm, "MD5");
        assert_eq!(got[0].location, "sample.py:6");
        assert_eq!(got[1].algorithm, "SHA-1");
        assert_eq!(got[1].location, "sample.py:7");
        assert_eq!(got[2].algorithm, "SHA-256");
        assert_eq!(got[2].location, "sample.py:8");
    }

    #[test]
    fn detects_from_hashlib_import_and_aliases() {
        let code = r#"
from hashlib import md5, sha1 as legacy_sha1, new

a = md5(b"hi")
b = legacy_sha1(b"hi")
c = new("md5", b"hi")
d = new(name="sha-1", data=b"hi")
"#;
        let got = scan_python_source(code, Path::new("auth/login.py")).unwrap();
        let algs: Vec<(&str, &str)> = got
            .iter()
            .map(|f| (f.algorithm.as_str(), f.location.as_str()))
            .collect();
        assert_eq!(
            algs,
            vec![
                ("MD5", "auth/login.py:4"),
                ("SHA-1", "auth/login.py:5"),
                ("MD5", "auth/login.py:6"),
                ("SHA-1", "auth/login.py:7"),
            ]
        );
    }

    #[test]
    fn detects_hashlib_new_and_module_alias() {
        let code = r#"
import hashlib as hl

x = hashlib.new("md5")
y = hl.new('SHA-1')
z = hl.sha256(b"ok")
"#;
        let got = scan_python_source(code, Path::new("app.py")).unwrap();
        let algs: Vec<&str> = got.iter().map(|f| f.algorithm.as_str()).collect();
        assert_eq!(algs, vec!["MD5", "SHA-1", "SHA-256"]);
    }

    #[test]
    fn detects_pycryptodome_ciphers_hashes_and_rsa_keys() {
        let code = r#"
from Crypto.Cipher import DES, DES3, ARC4, AES
from Cryptodome.PublicKey import RSA, ECC
from Crypto.Hash import MD5

c1 = DES.new(b"8bytekey", DES.MODE_ECB)
c2 = DES3.new(b"16bytekey1234567", DES3.MODE_CBC)
c3 = ARC4.new(b"secret")
c4 = AES.new(b"0123456789abcdef", AES.MODE_GCM)
k1 = RSA.generate(1024)
k2 = ECC.generate(curve="P-256")
h1 = MD5.new(b"x")
"#;
        let got = scan_python_source(code, Path::new("payment/crypto.py")).unwrap();
        let summary: Vec<(&str, Option<u32>)> = got
            .iter()
            .map(|f| (f.algorithm.as_str(), f.key_size))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("DES", Some(56)),
                ("3DES", Some(168)),
                ("RC4", None),
                ("AES", None),
                ("RSA", Some(1024)),
                ("ECDSA", Some(256)),
                ("MD5", None),
            ]
        );
    }

    #[test]
    fn detects_cryptography_hazmat_and_ssl_versions() {
        let code = r#"
import ssl
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519

h = hashes.SHA1()
c1 = algorithms.AES128(b"0123456789abcdef")
c2 = algorithms.TripleDES(b"x" * 24)
k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
k2 = ed25519.Ed25519PrivateKey.generate()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
ctx.minimum_version = ssl.TLSVersion.TLSv1_1
"#;
        let got = scan_python_source(code, Path::new("net/tls.py")).unwrap();
        let summary: Vec<(&str, Option<u32>)> = got
            .iter()
            .map(|f| (f.algorithm.as_str(), f.key_size))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("SHA-1", None),
                ("AES", Some(128)),
                ("3DES", Some(168)),
                ("RSA", Some(2048)),
                ("Ed25519", Some(256)),
                ("TLSv1.0", None),
                ("TLSv1.1", None),
            ]
        );
    }

    #[test]
    fn json_schema_has_exact_six_fields() {
        let f = Finding {
            source: "ast".to_string(),
            algorithm: "MD5".to_string(),
            key_size: None,
            location: "sample.py:5".to_string(),
            service: None,
            confidence: "high".to_string(),
        };
        let v = serde_json::to_value(&f).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 6);
        assert_eq!(obj.get("source").and_then(|x| x.as_str()), Some("ast"));
        assert_eq!(obj.get("algorithm").and_then(|x| x.as_str()), Some("MD5"));
        assert!(obj.get("key_size").unwrap().is_null());
        assert_eq!(
            obj.get("location").and_then(|x| x.as_str()),
            Some("sample.py:5")
        );
        assert!(obj.get("service").unwrap().is_null());
        assert_eq!(obj.get("confidence").and_then(|x| x.as_str()), Some("high"));
    }

    #[test]
    fn scans_directory_recursively_and_ignores_non_python() {
        let dir = make_temp_dir("dirscan");
        let sub = dir.join("auth");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("login.py"), "from hashlib import md5\nmd5(b'x')\n").unwrap();
        fs::write(dir.join("notes.txt"), "hashlib.md5('not python')\n").unwrap();

        let got = scan_path(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(got.len(), 1);
        assert_eq!(got[0].algorithm, "MD5");
        assert_eq!(got[0].location, "auth/login.py:2");
    }
}
