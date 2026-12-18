use goblin::elf::Elf;
use goblin::Object;
use serde::Serialize;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::process;

const CRYPTO_SYMBOLS: &[(&str, &str)] = &[
    ("MD5_Init", "MD5"),
    ("EVP_sha1", "SHA-1"),
    ("DES_ecb_encrypt", "DES"),
    ("RSA_generate_key_ex", "RSA"),
];

const AES_SBOX_PREFIX: &[u8] = &[0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
const RSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

#[derive(Serialize)]
struct Finding {
    category: String,
    algorithm: String,
    indicator: String,
    confidence: String,
    offset: Option<usize>,
}

#[derive(Serialize)]
struct ScanReport {
    file: String,
    is_elf: bool,
    findings: Vec<Finding>,
}

fn find_all_subsequences(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(idx, window)| (window == needle).then_some(idx))
        .collect()
}

fn collect_elf_symbols(elf: &Elf<'_>) -> HashSet<String> {
    let mut names = HashSet::new();

    for sym in &elf.syms {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }

    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }

    names
}

fn main() {
    let mut args = env::args().skip(1);
    let Some(file_path) = args.next() else {
        eprintln!("Usage: binary-scanner <file>");
        process::exit(2);
    };

    let bytes = fs::read(&file_path).unwrap_or_else(|err| {
        eprintln!("Failed to read {}: {}", file_path, err);
        process::exit(1);
    });

    let mut findings = Vec::new();
    let mut is_elf = false;

    match Object::parse(&bytes) {
        Ok(Object::Elf(elf)) => {
            is_elf = true;
            let symbols = collect_elf_symbols(&elf);

            for &(symbol, algorithm) in CRYPTO_SYMBOLS {
                let matched = symbols
                    .iter()
                    .any(|s| s == symbol || s.starts_with(&format!("{}@@", symbol)));
                if matched {
                    findings.push(Finding {
                        category: "symbol".to_string(),
                        algorithm: algorithm.to_string(),
                        indicator: symbol.to_string(),
                        confidence: "high".to_string(),
                        offset: None,
                    });
                }
            }
        }
        Ok(_) => {
            eprintln!(
                "Warning: {} is not an ELF binary; running byte-pattern checks only.",
                file_path
            );
        }
        Err(err) => {
            eprintln!(
                "Warning: failed to parse ELF header ({}); running byte-pattern checks only.",
                err
            );
        }
    }

    for offset in find_all_subsequences(&bytes, AES_SBOX_PREFIX) {
        findings.push(Finding {
            category: "byte_pattern".to_string(),
            algorithm: "AES".to_string(),
            indicator: "63 7C 77 7B F2 6B 6F C5".to_string(),
            confidence: "medium".to_string(),
            offset: Some(offset),
        });
    }

    for offset in find_all_subsequences(&bytes, RSA_OID) {
        findings.push(Finding {
            category: "byte_pattern".to_string(),
            algorithm: "RSA".to_string(),
            indicator: "2A 86 48 86 F7 0D 01 01 01".to_string(),
            confidence: "medium".to_string(),
            offset: Some(offset),
        });
    }

    let report = ScanReport {
        file: file_path,
        is_elf,
        findings,
    };

    let json = serde_json::to_string_pretty(&report).unwrap_or_else(|err| {
        eprintln!("Failed to serialize binary_findings.json: {}", err);
        process::exit(1);
    });

    fs::write("binary_findings.json", format!("{}\n", json)).unwrap_or_else(|err| {
        eprintln!("Failed to write binary_findings.json: {}", err);
        process::exit(1);
    });
}
