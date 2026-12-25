use std::{env, fs, path::PathBuf};

fn parse_string_key(content: &str, key: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim();
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            return Some(v[1..v.len() - 1].to_owned());
        }
    }
    None
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let cfg_path = manifest_dir.join("../loader.toml");
    println!("cargo:rerun-if-changed={}", cfg_path.display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("certs/ca.pem").display()
    );

    println!("cargo:rerun-if-env-changed=SIMONA_SERVER_URL");
    println!("cargo:rerun-if-env-changed=LOADER_DEFAULT_SERVER_URL");
    let default_url = env::var("SIMONA_SERVER_URL")
        .or_else(|_| env::var("LOADER_DEFAULT_SERVER_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            fs::read_to_string(&cfg_path)
                .ok()
                .and_then(|c| parse_string_key(&c, "server_url"))
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "http://127.0.0.1:8787".to_owned());

    let bytes = default_url.as_bytes();
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325 ^ (bytes.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for &b in bytes {
        seed ^= b as u64;
        seed = seed.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let splitmix = |state: u64| -> u64 {
        let mut z = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let enc: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let mix = splitmix(seed.wrapping_add((i as u64).wrapping_mul(0x517c_c1b7_2722_0a95)));
            let k1 = (mix & 0xff) as u8;
            let k2 = ((mix >> 8) & 0xff) as u8;
            let rot = ((mix >> 16) & 7) as u32;
            b.wrapping_add(k1).rotate_left(rot) ^ k2
        })
        .collect();

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let out_file = out_dir.join("build_config.rs");
    let code = format!(
        "pub const BUILD_SERVER_URL_SEED: u64 = {seed}u64;\npub const BUILD_SERVER_URL_ENC: &[u8] = &{enc:?};\n"
    );
    fs::write(out_file, code).expect("write build_config.rs");
}
