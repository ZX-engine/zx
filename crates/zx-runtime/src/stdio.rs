use crate::{Runtime, RuntimeResult, serve_stream};
use std::io;

/// Serves ZXWP on stdin/stdout, reserving stdout for protocol bytes.
///
/// # Errors
///
/// Returns a transport, protocol, dispatch, or shutdown error.
pub fn serve_stdio(runtime: &Runtime) -> RuntimeResult<()> {
    if runtime.config().diagnostic_logging {
        eprintln!(
            "ZX runtime ready on stdio for workspace {}",
            runtime.workspace_root().display()
        );
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let result = serve_stream(runtime, &mut input, &mut output, false);
    if runtime.is_accepting() {
        runtime.shutdown()?;
    }
    result
}

/// Serves ZXWP over caller-provided streams for embedding and deterministic tests.
///
/// # Errors
///
/// Returns a transport, protocol, or dispatch error.
pub fn serve_stdio_streams<R: io::Read, W: io::Write>(
    runtime: &Runtime,
    input: &mut R,
    output: &mut W,
) -> RuntimeResult<()> {
    serve_stream(runtime, input, output, false)
}
