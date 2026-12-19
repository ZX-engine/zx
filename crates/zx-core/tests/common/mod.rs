use std::{fs, path::Path};

#[derive(Debug)]
pub struct ProjectFixture {
    directory: tempfile::TempDir,
}

impl ProjectFixture {
    pub fn empty() -> Self {
        let directory = tempfile::tempdir().expect("temporary fixture");
        // Anchor discovery at the fixture even when a developer has initialized
        // ZX metadata in an ancestor such as the user profile directory.
        fs::create_dir(directory.path().join(".git")).expect("fixture discovery marker");
        Self { directory }
    }
    pub fn root(&self) -> &Path {
        self.directory.path()
    }
    pub fn write(&self, relative: &str, bytes: &[u8]) {
        let target = self.root().join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("fixture parents");
        }
        fs::write(target, bytes).expect("fixture file");
    }
    pub fn populated() -> Self {
        let fixture = Self::empty();
        fixture.write("Cargo.toml", b"[package]\nname = \"fixture\"\n");
        fixture.write(
            "src/main.rs",
            "fn main() { println!(\"مرحبا\"); }\n".as_bytes(),
        );
        fixture.write("src/lf.txt", b"one\ntwo\n");
        fixture.write("src/crlf.txt", b"one\r\ntwo\r\n");
        fixture.write("assets/binary.bin", &[0, 1, 2, 255]);
        fixture.write("target/ignored.txt", b"ignored\n");
        fixture
    }
}
