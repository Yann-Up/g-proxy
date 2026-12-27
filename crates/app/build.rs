#[cfg(windows)]
fn main() {
    use image::{
        ExtendedColorType,
        codecs::ico::{IcoEncoder, IcoFrame},
        imageops::FilterType,
    };
    use std::{env, fs, io::Cursor, path::Path};

    const LOGO: &str = "assets/gpui-proxy-logo.png";
    const ICON_SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];
    const EXE_NAME: &str = "gpui-proxy.exe";
    const FILE_DESCRIPTION: &str = "GProxy desktop client";

    println!("cargo:rerun-if-changed={LOGO}");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION is set by Cargo");
    let version_tuple = version_tuple(&version);

    let source = image::open(LOGO).expect("decode application logo");
    let frames = ICON_SIZES
        .into_iter()
        .map(|size| {
            let image = source
                .resize_exact(size, size, FilterType::Lanczos3)
                .to_rgba8();
            IcoFrame::as_png(image.as_raw(), size, size, ExtendedColorType::Rgba8)
        })
        .collect::<Result<Vec<_>, _>>()
        .expect("resize application logo");

    let mut icon = Cursor::new(Vec::new());
    IcoEncoder::new(&mut icon)
        .encode_images(&frames)
        .expect("encode multi-size application icon");

    let out_dir = env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let icon_path = Path::new(&out_dir).join("gpui-proxy.ico");
    let resource_path = Path::new(&out_dir).join("gpui-proxy.rc");
    fs::write(&icon_path, icon.into_inner()).expect("write application icon");
    // GPUI's `windows-manifest` feature already links RT_MANIFEST id 1 (asInvoker, PerMonitorV2,
    // Common-Controls v6) into gpui-proxy.exe; embedding a second manifest id 1 fails with CVT1100.
    fs::write(
        &resource_path,
        rc_script(
            &icon_path,
            &version,
            &version_tuple,
            EXE_NAME,
            FILE_DESCRIPTION,
        ),
    )
    .expect("write Windows resources script");

    embed_resource::compile(&resource_path, embed_resource::NONE)
        .manifest_required()
        .expect("compile Windows application resources");
}

#[cfg(windows)]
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

#[cfg(windows)]
fn rc_string_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(windows)]
fn rc_script(
    icon_path: &std::path::Path,
    version: &str,
    version_tuple: &str,
    exe_name: &str,
    description: &str,
) -> String {
    let icon = rc_string_path(icon_path);
    format!(
        "1 ICON \"{icon}\"\n1 VERSIONINFO\nFILEVERSION {version_tuple}\nPRODUCTVERSION {version_tuple}\nFILEFLAGSMASK 0x3fL\nFILEFLAGS 0x0L\nFILEOS 0x40004L\nFILETYPE 0x1L\nFILESUBTYPE 0x0L\nBEGIN\n  BLOCK \"StringFileInfo\"\n  BEGIN\n    BLOCK \"040904b0\"\n    BEGIN\n      VALUE \"CompanyName\", \"GProxy\"\n      VALUE \"FileDescription\", \"{description}\"\n      VALUE \"FileVersion\", \"{version}\"\n      VALUE \"InternalName\", \"{exe_name}\"\n      VALUE \"LegalCopyright\", \"Copyright (C) GProxy contributors (MIT License)\"\n      VALUE \"OriginalFilename\", \"{exe_name}\"\n      VALUE \"ProductName\", \"GProxy\"\n      VALUE \"ProductVersion\", \"{version}\"\n    END\n  END\n  BLOCK \"VarFileInfo\"\n  BEGIN\n    VALUE \"Translation\", 0x409, 1200\n  END\nEND\n"
    )
}

#[cfg(not(windows))]
fn main() {}
