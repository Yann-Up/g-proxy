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

    println!("cargo:rerun-if-changed={LOGO}");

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
    fs::write(
        &resource_path,
        format!(
            "1 ICON \"{}\"\n",
            icon_path.to_string_lossy().replace('\\', "/")
        ),
    )
    .expect("write Windows icon resource");

    embed_resource::compile(&resource_path, embed_resource::NONE)
        .manifest_required()
        .expect("compile Windows icon resource");
}

#[cfg(not(windows))]
fn main() {}
