use super::{io, Kernel, Saved};

const HOOK_PATH: &str = "/opt/etc/ndm/netfilter.d/89-n2s-rust-acceleration.sh";
// All writes use the kernel's existing NDM event. Never invoke ndmc here:
// it can queue another firewall event recursively.
fn body(saved: &Saved) -> String {
    format!(
        r#"#!/bin/sh
# nfqws2-strategy rust PPE {}
set -e
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{}' ] || exit 0
for key in {}; do
  path=/proc/sys/$(printf '%s' "$key" | tr . /)
  if [ -e "$path" ] && [ "$(cat "$path")" != 0 ]; then sysctl -w "$key=0" >/dev/null; fi
done
if [ -w /proc/sys/net/hwnat/ppe_flush ]; then sysctl -w net.hwnat.ppe_flush=1 >/dev/null; fi
if [ -w /proc/sys/net/core/swnat_reset ]; then sysctl -w net.core.swnat_reset=1 >/dev/null; fi
"#,
        saved.id,
        saved.boot,
        super::FLAGS.join(" ")
    )
}
const ACTION: &str = r#"set -eu
file=$1; mode=$2; dir=${file%/*}
if [ ! -d "$dir" ]; then [ "$mode" = remove ] && exit 0; mkdir -p "$dir"; fi
[ ! -L "$file" ] || exit 1
tmp=$(mktemp "$dir/.n2s-ppe.XXXXXX") || exit 1
trap 'rm -f "$tmp"' EXIT
cat >"$tmp"
if [ -e "$file" ]; then
  [ -f "$file" ] || exit 1
  if ! cmp -s "$tmp" "$file"; then
    case "$(sed -n 2p "$file")" in
      '# nfqws2-strategy rust PPE '*) ;;
      *) exit 1;;
    esac
  fi
  if [ "$mode" = remove ]; then rm "$file"; else chmod 0755 "$tmp" && mv -f "$tmp" "$file"; fi
  exit
fi
[ "$mode" = install ] || exit 0
chmod 0755 "$tmp" && mv -f "$tmp" "$file""#;
pub(super) fn set(k: &Kernel<'_>, saved: &Saved, install: bool) -> io::Result<()> {
    k.run
        .run_input(
            "sh",
            &[
                "-c",
                ACTION,
                "awg-ppe-hook",
                HOOK_PATH,
                if install { "install" } else { "remove" },
            ],
            body(saved).as_bytes(),
            k.deadline,
        )
        .map(drop)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::ACTION;

    fn action(file: &std::path::Path, mode: &str, body: &str) -> std::process::Output {
        use std::io::Write;
        let mut child = std::process::Command::new("sh")
            .args(["-c", ACTION, "awg-ppe-hook"])
            .arg(file)
            .arg(mode)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    #[test]
    fn managed_hook_is_replaced_but_foreign_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("89.sh");
        let old = "#!/bin/sh\n# nfqws2-strategy rust PPE aaaaaaaaaaaa\nold\n";
        let new = "#!/bin/sh\n# nfqws2-strategy rust PPE bbbbbbbbbbbb\nnew\n";
        assert!(action(&file, "install", old).status.success());
        assert!(action(&file, "install", new).status.success());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), new);
        assert!(!std::fs::metadata(&file).unwrap().permissions().readonly());
        assert!(action(&file, "remove", new).status.success());
        assert!(!file.exists());

        let foreign = "#!/bin/sh\n# someone else\n";
        std::fs::write(&file, foreign).unwrap();
        assert!(!action(&file, "install", old).status.success());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), foreign);
    }
}
