use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const BIN_NAME: &str = "gpui-proxy-service-setup";
const EXE_NAME: &str = "gpui-proxy-service-setup.exe";
const FILE_DESCRIPTION: &str = "GProxy native service installer";

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let logo = manifest_dir.join("../app/assets/gpui-proxy-logo.png");
    println!("cargo:rerun-if-changed={}", logo.display());
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION is set by Cargo");
    let version_tuple = version_tuple(&version);
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let icon_path = out_dir.join("gpui-proxy.ico");
    let manifest_path = out_dir.join(format!("{BIN_NAME}.manifest"));
    let rc_path = out_dir.join(format!("{BIN_NAME}.rc"));
    let res_path = out_dir.join(format!("{BIN_NAME}-resource.lib"));

    write_ico(&logo, &icon_path, &out_dir);
    fs::write(
        &manifest_path,
        manifest_xml(&version, EXE_NAME, FILE_DESCRIPTION),
    )
    .expect("write service manifest");
    fs::write(
        &rc_path,
        rc_script(
            &icon_path,
            &manifest_path,
            &version,
            &version_tuple,
            EXE_NAME,
            FILE_DESCRIPTION,
        ),
    )
    .expect("write service resource script");

    let rc_exe = find_rc_exe();
    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg("/I")
        .arg(&out_dir)
        .arg(&rc_path)
        .status()
        .unwrap_or_else(|e| panic!("run rc.exe at {} failed: {e}", rc_exe.display()));
    assert!(
        status.success(),
        "rc.exe failed for {} with {status}",
        rc_path.display()
    );
    println!("cargo:rustc-link-arg-bin={BIN_NAME}={}", res_path.display());
}

fn write_ico(source_png: &Path, icon_path: &Path, out_dir: &Path) {
    assert!(
        source_png.is_file(),
        "logo PNG missing at {}",
        source_png.display()
    );
    let script_path = out_dir.join("make-gpui-proxy-ico.ps1");
    fs::write(&script_path, ICO_SCRIPT).expect("write icon generation PowerShell script");
    let status = Command::new(powershell_exe())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .arg("-SourcePng")
        .arg(source_png)
        .arg("-OutIco")
        .arg(icon_path)
        .status()
        .expect("run icon generation PowerShell");
    assert!(status.success(), "icon generation failed with {status}");
    assert!(icon_path.is_file(), "icon generation produced no .ico");
}

fn powershell_exe() -> PathBuf {
    if let Some(root) = env::var_os("SystemRoot") {
        let candidate = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("powershell.exe")
}

fn reg_exe() -> PathBuf {
    if let Some(root) = env::var_os("SystemRoot") {
        let candidate = PathBuf::from(root).join(r"System32\reg.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("reg.exe")
}

fn find_rc_exe() -> PathBuf {
    if let Ok(target) = env::var("TARGET") {
        for key in [
            format!("RC_{target}"),
            format!("RC_{}", target.replace('-', "_")),
            "RC".to_string(),
        ] {
            println!("cargo:rerun-if-env-changed={key}");
            if let Some(value) = env::var_os(&key) {
                let candidate = PathBuf::from(value);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => "x64",
    };
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(dir) = env::var_os("WindowsSdkDir") {
        roots.push(PathBuf::from(dir));
    }
    roots.extend(registry_kits_root10());
    roots.push(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10"));
    roots.push(PathBuf::from(r"C:\Program Files\Windows Kits\10"));
    for root in roots {
        if let Some(found) = rc_under_root(&root, arch) {
            return found;
        }
    }
    if let Some(path) = env::var_os("PATH") {
        for dir in env::split_paths(&path) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    panic!("rc.exe not found in Windows SDK kits or PATH");
}

fn registry_kits_root10() -> Vec<PathBuf> {
    let output = Command::new(reg_exe())
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots",
            "/v",
            "KitsRoot10",
        ])
        .output();
    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("REG_SZ")?;
            let value = rest.trim();
            (!value.is_empty()).then(|| PathBuf::from(value))
        })
        .collect()
}

fn rc_under_root(root: &Path, arch: &str) -> Option<PathBuf> {
    let bin = root.join("bin");
    let mut versions: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&bin) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(parts) = numeric_version_parts(&name) else {
                continue;
            };
            let candidate = bin.join(&name).join(arch).join("rc.exe");
            if candidate.is_file() {
                versions.push((parts, candidate));
            }
        }
    }
    versions.sort_by(|a, b| b.0.cmp(&a.0));
    versions.into_iter().map(|(_, p)| p).next().or_else(|| {
        let legacy = bin.join(arch).join("rc.exe");
        legacy.is_file().then_some(legacy)
    })
}

fn numeric_version_parts(name: &str) -> Option<Vec<u32>> {
    let parts: Result<Vec<u32>, _> = name.split('.').map(|p| p.parse::<u32>()).collect();
    parts.ok().filter(|v| v.len() >= 3)
}

fn version_tuple(version: &str) -> String {
    let core = version
        .split(['-', '+'])
        .next()
        .expect("non-empty version core");
    let parts: Vec<u32> = core
        .split('.')
        .map(|part| {
            part.parse::<u16>()
                .unwrap_or_else(|_| panic!("invalid numeric version component '{part}'"))
                .into()
        })
        .collect();
    assert_eq!(
        parts.len(),
        3,
        "expected semver major.minor.patch, got {version}"
    );
    format!("{},{},{},0", parts[0], parts[1], parts[2])
}

fn rc_path_str(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn manifest_xml(version: &str, exe_name: &str, description: &str) -> String {
    let stem = exe_name.strip_suffix(".exe").unwrap_or(exe_name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n  <assemblyIdentity version=\"{version}.0\" processorArchitecture=\"*\" name=\"{stem}\" type=\"win32\"/>\n  <description>{description}</description>\n  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n    <security>\n      <requestedPrivileges>\n        <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>\n      </requestedPrivileges>\n    </security>\n  </trustInfo>\n  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\n    <application>\n      <supportedOS Id=\"{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}\"/>\n    </application>\n  </compatibility>\n</assembly>\n"
    )
}

fn rc_script(
    icon_path: &Path,
    manifest_path: &Path,
    version: &str,
    version_tuple: &str,
    exe_name: &str,
    description: &str,
) -> String {
    let icon = rc_path_str(icon_path);
    let manifest = rc_path_str(manifest_path);
    format!(
        "1 ICON \"{icon}\"\n1 24 \"{manifest}\"\n1 VERSIONINFO\nFILEVERSION {version_tuple}\nPRODUCTVERSION {version_tuple}\nFILEFLAGSMASK 0x3fL\nFILEFLAGS 0x0L\nFILEOS 0x40004L\nFILETYPE 0x1L\nFILESUBTYPE 0x0L\nBEGIN\n  BLOCK \"StringFileInfo\"\n  BEGIN\n    BLOCK \"040904b0\"\n    BEGIN\n      VALUE \"CompanyName\", \"GProxy\"\n      VALUE \"FileDescription\", \"{description}\"\n      VALUE \"FileVersion\", \"{version}\"\n      VALUE \"InternalName\", \"{exe_name}\"\n      VALUE \"LegalCopyright\", \"Copyright (C) GProxy contributors (MIT License)\"\n      VALUE \"OriginalFilename\", \"{exe_name}\"\n      VALUE \"ProductName\", \"GProxy\"\n      VALUE \"ProductVersion\", \"{version}\"\n    END\n  END\n  BLOCK \"VarFileInfo\"\n  BEGIN\n    VALUE \"Translation\", 0x409, 1200\n  END\nEND\n"
    )
}

const ICO_SCRIPT: &str = r#"param([string]$SourcePng, [string]$OutIco)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$srcImg = [System.Drawing.Image]::FromFile($SourcePng)
$sizes = @(16,24,32,48,64,128,256)
$pngs = New-Object System.Collections.Generic.List[byte[]]
foreach ($s in $sizes) {
  $bmp = New-Object System.Drawing.Bitmap($s, $s)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.DrawImage($srcImg, 0, 0, $s, $s)
  $ms = New-Object System.IO.MemoryStream
  $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  $pngs.Add($ms.ToArray())
  $ms.Dispose(); $g.Dispose(); $bmp.Dispose()
}
$srcImg.Dispose()
$out = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($out)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
  $s = $sizes[$i]
  $w.Write([byte]($s -band 0xff)); $w.Write([byte]($s -band 0xff)); $w.Write([byte]0); $w.Write([byte]0)
  $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$pngs[$i].Length); $w.Write([uint32]$offset)
  $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $w.Write($p) }
$w.Flush()
[System.IO.File]::WriteAllBytes($OutIco, $out.ToArray())
$w.Dispose(); $out.Dispose()
"#;
