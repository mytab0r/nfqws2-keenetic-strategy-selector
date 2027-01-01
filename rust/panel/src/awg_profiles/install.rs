use crate::{
    http::Shared,
    modules::install::{unpack_archive, BINARY_LIMIT},
    release_assets::{arch, asset_tag, bad, checksum, download, manifest},
};
use axum::{extract::State, Json};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Seek},
};

async fn install(s: &Shared) -> io::Result<String> {
    if !cfg!(target_os = "linux") {
        return Err(bad("установка движка доступна на Linux"));
    }
    let _lock = s
        .awg_installer
        .try_lock()
        .map_err(|_| bad("установка уже запущена"))?;
    let dst = s.awg_runtime.engine_path().to_path_buf();
    if dst.file_name().and_then(|n| n.to_str()) != Some("awgtun-cli") {
        return Err(bad(
            "встроенный движок обновляется пакетом nfqws2-strategy-awgtun",
        ));
    }
    if s.awg_runtime.engine()["tun_ok"] != true {
        return Err(bad("недоступен /dev/net/tun, необходим драйвер TUN"));
    }
    let name = format!("awgtun-cli-linux-{}.tar.gz", arch()?);
    let repo = &s.config.repo;
    let tag = asset_tag(&manifest(repo).await?, &name)?;
    let base = format!("https://github.com/{repo}/releases/download/{tag}");
    let mut sums = Vec::new();
    download(&format!("{base}/SHA256SUMS"), &mut sums, 1 << 20, 15).await?;
    let digest = checksum(&sums, &name)?;
    let dir = dst.parent().ok_or_else(|| bad("нет каталога движка"))?;
    fs::create_dir_all(dir)?;
    let archive = tempfile::tempfile_in(dir)?;
    let mut out = tokio::fs::File::from_std(archive);
    download(&format!("{base}/{name}"), &mut out, BINARY_LIMIT, 180).await?;
    let mut archive = out.into_std().await;
    archive.rewind()?;
    tokio::task::spawn_blocking(move || unpack_archive(archive, digest, &dst, "n2s-awg-engine"))
        .await??;
    Ok(format!("установлен движок AmneziaWG из выпуска {tag}"))
}

pub(super) async fn handle(State(s): State<Shared>) -> Json<Value> {
    Json(match install(&s).await {
        Ok(detail) => {
            s.logs.append("awg2", "info", &detail);
            json!({"ok":true,"detail":detail})
        }
        Err(e) => json!({"ok":false,"error":e.to_string()}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::install::test_static_elf;
    use flate2::{write::GzEncoder, Compression};
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::path::Path;
    fn blob() -> Vec<u8> {
        test_static_elf()
    }
    fn bundle(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            tar.append_data(&mut h, name, &data[..]).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }
    fn apply(bytes: &[u8], correct: bool, dst: &Path) -> io::Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        file.rewind()?;
        let digest = if correct {
            Sha256::digest(bytes).into()
        } else {
            [0; 32]
        };
        unpack_archive(file, digest, dst, "awgtun-cli")
    }
    #[test]
    fn verified_archive_atomically_replaces_engine() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("awgtun-cli");
        fs::write(&dst, b"previous").unwrap();
        let name = "awgtun-cli";
        let good = bundle(&[(name, blob())]);
        let duplicate = bundle(&[(name, blob()), (name, blob())]);
        for bytes in [
            &good[..good.len() - 5],
            &duplicate,
            &bundle(&[("other", blob())]),
            &bundle(&[(name, vec![0; 128])]),
        ] {
            assert!(apply(bytes, true, &dst).is_err());
            assert_eq!(fs::read(&dst).unwrap(), b"previous");
        }
        assert!(apply(&good, false, &dst).is_err());
        apply(&good, true, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), blob());
    }
}
