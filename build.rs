use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Hanya embed UAC manifest `requireAdministrator` ke binary `itms-agent-control` saat feature `gui` aktif.
    // Binary `itms-agents-daemon` TIDAK diberi manifest requireAdministrator agar `--version` smoke test
    // dapat berjalan mulus tanpa memicu prompt UAC.
    if env::var("CARGO_FEATURE_GUI").is_ok() && env::var("CARGO_CFG_WINDOWS").is_ok() {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
        let manifest_path = out_dir.join("itms-agent-control.manifest");
        let rc_path = out_dir.join("itms-agent-control.rc");
        let res_path = out_dir.join("itms-agent-control.res.o");

        let manifest_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="0.6.2.0" processorArchitecture="amd64" name="ITMS.AgentControl" type="win32"/>
  <description>ITMS Endpoint Agent Admin Control</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#;

        fs::write(&manifest_path, manifest_xml).expect("Failed to write UAC manifest");

        let manifest_escaped = manifest_path.to_string_lossy().replace('\\', "\\\\");
        let rc_content = format!("1 24 \"{}\"\n", manifest_escaped);
        fs::write(&rc_path, rc_content).expect("Failed to write RC file");

        let status = Command::new("windres")
            .args([
                rc_path.to_string_lossy().as_ref(),
                "-O",
                "coff",
                "-o",
                res_path.to_string_lossy().as_ref(),
            ])
            .status();

        match status {
            Ok(s) if s.success() => {
                println!(
                    "cargo:rustc-link-arg-bin=itms-agent-control={}",
                    res_path.display()
                );
            }
            Ok(s) => {
                println!("cargo:warning=windres exited with status {:?}", s.code());
            }
            Err(e) => {
                println!("cargo:warning=windres tidak ditemukan ({}); manifest UAC dilewati", e);
            }
        }
    }
}
