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
    /// Local module aliases bound to `hashlib` (defaults to `"hashlib"`).
    hashlib_modules: HashSet<String>,
    /// Local names imported directly from `hashlib` mapped to canonical algorithm names.
    direct_funcs: HashMap<String, String>,
    /// Local names bound to `hashlib.new`.
    new_funcs: HashSet<String>,
}

/// Normalize Python hashlib algorithm names to canonical team names.
fn canonical_hash_algorithm(name: &str) -> Option<&'static str> {
    let cleaned = name.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match cleaned.as_str() {
        "md5" => Some("MD5"),
        "sha1" => Some("SHA-1"),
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

/// Extract unquoted text from a Python string literal AST node.
/// Returns `None` for non-literal expressions (e.g., variables or f-strings with expressions).
fn extract_string_literal(node: Node, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    // Reject strings containing interpolations.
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

/// Extract the algorithm string from the first argument (or `name=...`) of `hashlib.new(...)`.
fn extract_hashlib_new_arg(args_node: Node, source: &[u8]) -> Option<String> {
    for i in 0..args_node.named_child_count() {
        let arg = args_node.named_child(i)?;
        if arg.kind() == "keyword_argument" {
            let key = arg.child_by_field_name("name")?.utf8_text(source).ok()?;
            if key == "name" {
                let val = arg.child_by_field_name("value")?;
                return extract_string_literal(val, source);
            }
        } else if i == 0 {
            return extract_string_literal(arg, source);
        }
    }
    None
}

/// First pass: collect `import hashlib [as h]` and `from hashlib import ...`.
fn collect_imports(node: Node, source: &[u8], imports: &mut ImportState) {
    match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for name_node in node.children_by_field_name("name", &mut cursor) {
                match name_node.kind() {
                    "dotted_name" => {
                        if name_node.utf8_text(source).ok() == Some("hashlib") {
                            imports.hashlib_modules.insert("hashlib".to_string());
                        }
                    }
                    "aliased_import" => {
                        let orig = name_node
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(source).ok());
                        let alias = name_node
                            .child_by_field_name("alias")
                            .and_then(|n| n.utf8_text(source).ok());
                        if let (Some("hashlib"), Some(alias_name)) = (orig, alias) {
                            imports.hashlib_modules.insert(alias_name.to_string());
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
            if module == Some("hashlib") {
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
                        if orig_name == "new" {
                            imports.new_funcs.insert(local_name.to_string());
                        } else if let Some(alg) = canonical_hash_algorithm(orig_name) {
                            imports
                                .direct_funcs
                                .insert(local_name.to_string(), alg.to_string());
                        }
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

/// Second pass: walk AST calls and emit deduplicated findings.
fn collect_calls(
    node: Node,
    source: &[u8],
    file_path: &Path,
    imports: &ImportState,
    seen: &mut HashSet<(String, String)>,
    findings: &mut Vec<Finding>,
) {
    if node.kind() == "call" {
        if let (Some(func), Some(args)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            let mut matched_alg: Option<String> = None;

            match func.kind() {
                "attribute" => {
                    let obj = func
                        .child_by_field_name("object")
                        .and_then(|n| n.utf8_text(source).ok());
                    let attr = func
                        .child_by_field_name("attribute")
                        .and_then(|n| n.utf8_text(source).ok());
                    if let (Some(obj_name), Some(attr_name)) = (obj, attr) {
                        if imports.hashlib_modules.contains(obj_name) {
                            if attr_name == "new" {
                                if let Some(alg_arg) = extract_hashlib_new_arg(args, source) {
                                    if let Some(alg) = canonical_hash_algorithm(&alg_arg) {
                                        matched_alg = Some(alg.to_string());
                                    }
                                }
                            } else if let Some(alg) = canonical_hash_algorithm(attr_name) {
                                matched_alg = Some(alg.to_string());
                            }
                        }
                    }
                }
                "identifier" => {
                    if let Ok(name) = func.utf8_text(source) {
                        if let Some(alg) = imports.direct_funcs.get(name) {
                            matched_alg = Some(alg.clone());
                        } else if imports.new_funcs.contains(name) {
                            if let Some(alg_arg) = extract_hashlib_new_arg(args, source) {
                                if let Some(alg) = canonical_hash_algorithm(&alg_arg) {
                                    matched_alg = Some(alg.to_string());
                                }
                            }
                        }
                    }
                }
                _ => {}
            }

            if let Some(algorithm) = matched_alg {
                // Tree-sitter rows are 0-indexed, so add 1 for human-readable line numbers.
                let line = func.start_position().row + 1;
                let location = normalize_location(file_path, line);
                let key = (algorithm.clone(), location.clone());
                if seen.insert(key) {
                    findings.push(Finding {
                        source: "ast".to_string(),
                        algorithm,
                        key_size: None,
                        location,
                        service: None,
                        confidence: "high".to_string(),
                    });
                }
            }
        }
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            collect_calls(child, source, file_path, imports, seen, findings);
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
    // Always treat bare `hashlib.*` calls as valid even in snippets missing an import.
    imports.hashlib_modules.insert("hashlib".to_string());

    let src_bytes = source_code.as_bytes();
    collect_imports(tree.root_node(), src_bytes, &mut imports);

    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    collect_calls(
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
            if matches!(name, ".git" | "target" | "__pycache__" | ".venv" | "node_modules") {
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

    all_findings.sort_by(|a, b| (&a.location, &a.algorithm).cmp(&(&b.location, &b.algorithm)));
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
        assert_eq!(
            obj.get("confidence").and_then(|x| x.as_str()),
            Some("high")
        );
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
