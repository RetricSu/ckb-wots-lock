use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    tauri_build::build();
    embed_frontend_dist();
}

/// Embeds the built frontend `dist/` static bundle into the Rust binary so the desktop app's
/// built-in LAN HTTPS server can serve the Mobile Guard web page directly to a phone with zero
/// external hosting or sidecar files.
fn embed_frontend_dist() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist_dir = manifest_dir.join("../dist");
    println!("cargo:rerun-if-changed={}", dist_dir.display());

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if dist_dir.is_dir() {
        collect_files(&dist_dir, &dist_dir, &mut files);
    } else {
        println!(
            "cargo:warning=frontend dist/ not found at {}; run `pnpm build` in apps/wots-vault to embed LAN Guard assets",
            dist_dir.display()
        );
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_file = out_dir.join("embedded_guard_assets.rs");
    let mut code = String::from("pub static EMBEDDED_GUARD_ASSETS: &[(&str, &str, &[u8])] = &[\n");
    for (rel_key, abs_path) in &files {
        println!("cargo:rerun-if-changed={}", abs_path.display());
        let mime = mime_for_path(rel_key);
        code.push_str(&format!(
            "    ({:?}, {:?}, include_bytes!({:?}).as_slice()),\n",
            rel_key,
            mime,
            abs_path.display().to_string()
        ));
    }
    code.push_str("];\n");
    fs::write(out_file, code).expect("write embedded_guard_assets.rs");
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let key = rel.to_string_lossy().replace('\\', "/");
            // Never serve server-only endpoints or dotfiles as static files.
            if !key.starts_with('.') && !key.starts_with("guard-pair-base.json") {
                out.push((key, path.clone()));
            }
        }
    }
}

fn mime_for_path(rel: &str) -> &'static str {
    match rel.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}
