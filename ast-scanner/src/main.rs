use std::env;
use std::fs;
use std::process;
use tree_sitter::{Parser, Query, QueryCursor, StreamingIterator};

// Tree-sitter query to match Python calls like `hashlib.md5(...)` and `hashlib.sha1(...)`.
const PYTHON_HASH_QUERY: &str = r#"
(call
  function: (attribute
    object: (identifier) @obj
    attribute: (identifier) @method)
  arguments: (argument_list)
  (#eq? @obj "hashlib")
  (#match? @method "^(md5|sha1)$")) @hash_call
"#;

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

    let mut parser = Parser::new();
    let language = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&language)
        .expect("Failed to load Python grammar into Tree-sitter parser");

    let tree = parser.parse(&source_code, None).unwrap_or_else(|| {
        eprintln!("Tree-sitter failed to parse '{}'", file_path);
        process::exit(1);
    });

    let query = Query::new(&language, PYTHON_HASH_QUERY).unwrap_or_else(|err| {
        eprintln!("Invalid Tree-sitter query: {:?}", err);
        process::exit(1);
    });

    let method_capture_idx: u32 = query
        .capture_index_for_name("method")
        .expect("Capture 'method' should exist in query");

    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), source_code.as_bytes());

    println!("Scanning '{}' for MD5 / SHA-1 calls:", file_path);
    let mut found_count = 0;

    while let Some(m) = matches.next() {
        for capture in m.captures {
            if capture.index == method_capture_idx {
                let method_name = capture
                    .node
                    .utf8_text(source_code.as_bytes())
                    .unwrap_or("");
                let algorithm = match method_name {
                    "md5" => "MD5",
                    "sha1" => "SHA-1",
                    other => other,
                };
                // Tree-sitter rows are 0-indexed, so add 1 for human-readable line numbers.
                let line = capture.node.start_position().row + 1;
                println!("  Found {} at line {}", algorithm, line);
                found_count += 1;
            }
        }
    }

    if found_count == 0 {
        println!("  No MD5 or SHA-1 calls found.");
    }
}