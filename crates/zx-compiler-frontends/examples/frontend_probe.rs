use std::path::Path;
use zx_compiler_frontends::{FrontendMode, analyze_source};
use zx_types::{ContentHash, FileId, LanguageKind};

fn main() {
    let cases = [
        (
            LanguageKind::Rust,
            "probe.rs",
            "pub fn add(a:i32,b:i32)->i32 { a+b }",
        ),
        (
            LanguageKind::C,
            "probe.c",
            "int add(int a,int b){return a+b;}",
        ),
        (
            LanguageKind::Cpp,
            "probe.cpp",
            "int add(int a,int b){return a+b;}",
        ),
        (
            LanguageKind::Go,
            "probe.go",
            "package probe\nfunc add(a int,b int) int { return a+b }\n",
        ),
        (
            LanguageKind::Java,
            "Probe.java",
            "class Probe { static int add(int a,int b){ return a+b; } }",
        ),
        (
            LanguageKind::Kotlin,
            "Probe.kt",
            "fun add(a:Int,b:Int):Int = a+b",
        ),
        (
            LanguageKind::CSharp,
            "Probe.cs",
            "class Probe { static int Add(int a,int b){ return a+b; } }",
        ),
        (
            LanguageKind::Python,
            "probe.py",
            "def add(a,b):\n    return a+b\n",
        ),
        (
            LanguageKind::TypeScript,
            "probe.ts",
            "function add(a:number,b:number):number{return a+b;}",
        ),
        (
            LanguageKind::Swift,
            "probe.swift",
            "func add(_ a:Int,_ b:Int)->Int { a+b }",
        ),
    ];
    println!("language,compiler_validated,diagnostics");
    for (language, path, source) in cases {
        let result = analyze_source(
            FileId::new(),
            Path::new(path),
            language,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::CompilerAssisted,
        );
        println!(
            "{language:?},{},{}",
            result.semantic.compiler_validated,
            result.semantic.diagnostics.len()
        );
    }
}
