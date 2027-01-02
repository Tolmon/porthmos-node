//! The one place that reads an image made from a hostile build, as root.
//!
//! `docker load` takes an image's names from its archive, so the archive is never passed on: only the
//! configuration and the layers are taken out of it, and a new one is written around them with the name the caller
//! chose. What is read is the layout `docker save` writes (`manifest.json` and `blobs/sha256/<hash>`); a link, an
//! extension header or any other path is refused.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

pub const MAX_LAYERS: usize = 128;
/// Layers, configurations and what an OCI layout keeps beside them.
const MAX_ENTRIES: usize = 512;
const MAX_MANIFEST: u64 = 64 * 1024;
const BLOCK: u64 = 512;
/// How long one read or write may stand still.
const STILL: Duration = Duration::from_secs(120);

const REFUSED: &str = "deploy.archive_refused";

/// The files of an image's configuration and layers.
pub struct Image {
    config: PathBuf,
    layers: Vec<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Manifest {
    config: String,
    layers: Vec<String>,
}

fn failed(why: io::Error) -> &'static str {
    tracing::warn!("the image: {why}");
    "deploy.load_failed"
}

/// The hash in `blobs/sha256/<hash>`, which is all such a name holds.
fn blob(name: &str) -> Option<&str> {
    let hash = name.strip_prefix("blobs/sha256/")?;
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(hash)
}

async fn fill(input: &mut (impl AsyncRead + Unpin), into: &mut [u8]) -> Result<(), &'static str> {
    // An archive that ends early is refused like any other.
    timeout(STILL, input.read_exact(into)).await.map_err(|_| REFUSED)?.map(drop).map_err(|_| REFUSED)
}

/// `size` bytes and the padding after them, into `out`.
async fn copy(input: &mut (impl AsyncRead + Unpin), size: u64, out: &mut impl Write) -> Result<(), &'static str> {
    let mut chunk = vec![0; 64 * 1024];
    let (mut left, mut padded) = (size, size.div_ceil(BLOCK) * BLOCK);
    while padded > 0 {
        let take = padded.min(chunk.len() as u64) as usize;
        fill(input, &mut chunk[..take]).await?;
        let wanted = left.min(take as u64) as usize;
        out.write_all(&chunk[..wanted]).map_err(failed)?;
        (left, padded) = (left - wanted as u64, padded - take as u64);
    }
    Ok(())
}

/// A header's name, kind and size. Only plain `ustar`, as `docker save` writes it.
fn header(block: &[u8]) -> Option<(String, u8, u64)> {
    let text = |field: &[u8]| {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        std::str::from_utf8(&field[..end]).ok().map(str::to_owned)
    };
    if &block[257..263] != b"ustar\0" {
        return None;
    }
    let (mut name, prefix) = (text(&block[..100])?, text(&block[345..500])?);
    if !prefix.is_empty() {
        name = format!("{prefix}/{name}");
    }
    let size = text(&block[124..136])?;
    let size = size.trim_end_matches(' ');
    let size = (!size.is_empty() && size.bytes().all(|b| (b'0'..=b'7').contains(&b)))
        .then(|| u64::from_str_radix(size, 8).ok())??;
    Some((name, block[156], size))
}

/// Reads the archive that is all of `input`, keeping its blobs in the empty folder `into`. `input` must end after
/// the archive (a `take` of its length): every size in it is held against that.
pub async fn unpack(input: &mut (impl AsyncRead + Unpin), into: &Path) -> Result<Image, &'static str> {
    let (mut manifest, mut blobs) = (None, BTreeMap::<String, PathBuf>::new());
    let mut entries = 0;
    loop {
        let mut block = [0; BLOCK as usize];
        fill(input, &mut block).await?;
        // The end. What pads the archive after it is the caller's to drain.
        if block == [0; BLOCK as usize] {
            break;
        }
        entries += 1;
        let (name, kind, size) = header(&block).ok_or(REFUSED)?;
        if entries > MAX_ENTRIES || size > crate::deploy::IMAGE_BYTES {
            return Err(REFUSED);
        }
        match kind {
            b'5' if size == 0 && matches!(name.as_str(), "blobs/" | "blobs/sha256/") => {}
            b'0' | 0 if name == "manifest.json" && manifest.is_none() && size <= MAX_MANIFEST => {
                let mut text = Vec::new();
                copy(input, size, &mut text).await?;
                manifest = Some(text);
            }
            // Docker's other descriptions of the image, which are not passed on.
            b'0' | 0 if matches!(name.as_str(), "index.json" | "oci-layout" | "repositories") => {
                copy(input, size, &mut io::sink()).await?;
            }
            b'0' | 0 => {
                let hash = blob(&name).ok_or(REFUSED)?;
                let path = into.join(hash);
                // `create_new`: a second entry of one name is refused, and nothing is followed.
                let mut file = fs::File::create_new(&path).map_err(|_| REFUSED)?;
                copy(input, size, &mut file).await?;
                blobs.insert(hash.to_owned(), path);
            }
            _ => return Err(REFUSED),
        }
    }
    let manifest: [Manifest; 1] = serde_json::from_slice(&manifest.ok_or(REFUSED)?).map_err(|_| REFUSED)?;
    let [Manifest { config, layers }] = manifest;
    let found = |name: &String| blob(name).and_then(|hash| blobs.get(hash)).cloned().ok_or(REFUSED);
    if layers.len() > MAX_LAYERS {
        return Err(REFUSED);
    }
    Ok(Image { config: found(&config)?, layers: layers.iter().map(found).collect::<Result<_, _>>()? })
}

fn entry(name: &str, size: u64) -> [u8; BLOCK as usize] {
    let mut block = [0; BLOCK as usize];
    let mut put = |at: usize, text: &str| block[at..at + text.len()].copy_from_slice(text.as_bytes());
    put(0, name);
    put(100, "0000644");
    put(108, "0000000");
    put(116, "0000000");
    put(124, &format!("{size:011o}"));
    put(136, "00000000000");
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\u{0}00");
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

impl Image {
    /// The archive around it that names it `reference` and says nothing else: its files, as `(name, path)`, and
    /// the manifest.
    fn files(&self, reference: &str) -> (Vec<u8>, Vec<(String, &Path)>) {
        let mut files = vec![("config.json".to_owned(), self.config.as_path())];
        files.extend(self.layers.iter().enumerate().map(|(at, path)| (format!("{at}.tar"), path.as_path())));
        let layers: Vec<&String> = files.iter().skip(1).map(|(name, _)| name).collect();
        let manifest = json!([{ "Config": "config.json", "RepoTags": [reference], "Layers": layers }]);
        (manifest.to_string().into_bytes(), files)
    }

    pub fn length(&self, reference: &str) -> io::Result<u64> {
        let (manifest, files) = self.files(reference);
        let padded = |size: u64| BLOCK + size.div_ceil(BLOCK) * BLOCK;
        let mut total = padded(manifest.len() as u64) + 2 * BLOCK;
        for (_, path) in files {
            total += padded(fs::metadata(path)?.len());
        }
        Ok(total)
    }

    /// Whether the archive to be written may be, with `free` bytes on the disk. A manifest may list one layer many
    /// times over, and each time is written out, so it can be far larger than what was read.
    pub fn fits(&self, reference: &str, free: u64) -> Result<(), &'static str> {
        let length = self.length(reference).map_err(failed)?;
        if length > crate::deploy::IMAGE_BYTES {
            return Err(REFUSED);
        }
        if free < length + crate::deploy::SPARE_BYTES { Err("deploy.disk_low") } else { Ok(()) }
    }

    /// Writes the archive, `length` bytes of it.
    pub async fn write(&self, reference: &str, out: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        async fn put(out: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
            timeout(STILL, out.write_all(bytes)).await.map_err(io::Error::other)?
        }
        let (manifest, files) = self.files(reference);
        let padding = |size: u64| vec![0; (size.div_ceil(BLOCK) * BLOCK - size) as usize];
        put(out, &entry("manifest.json", manifest.len() as u64)).await?;
        put(out, &manifest).await?;
        put(out, &padding(manifest.len() as u64)).await?;
        let mut chunk = vec![0; 64 * 1024];
        for (name, path) in files {
            let mut file = fs::File::open(path)?;
            let size = file.metadata()?.len();
            put(out, &entry(&name, size)).await?;
            loop {
                let read = file.read(&mut chunk)?;
                if read == 0 {
                    break;
                }
                put(out, &chunk[..read]).await?;
            }
            put(out, &padding(size)).await?;
        }
        put(out, &[0; 2 * BLOCK as usize]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, data) in entries {
            let mut block = entry(name, data.len() as u64);
            block[156] = *kind;
            out.extend_from_slice(&block);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    async fn read(archive: &[u8]) -> Result<(tempfile::TempDir, Image), &'static str> {
        let dir = tempfile::tempdir().unwrap();
        let image = unpack(&mut &archive[..], dir.path()).await?;
        Ok((dir, image))
    }

    #[test]
    fn a_layer_listed_many_times_counts_each_time() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name, size| {
            let path = dir.path().join(name);
            fs::File::create(&path).unwrap().set_len(size).unwrap();
            path
        };
        let (config, layer) = (file("config", 2), file("layer", 33 << 20));
        let image = |times| Image { config: config.clone(), layers: vec![layer.clone(); times] };
        let reference = "porthmos.invalid/shop/prod/web:1";
        assert_eq!(image(1).fits(reference, 2 << 30), Ok(()));
        assert_eq!(image(1).fits(reference, 1 << 30), Err("deploy.disk_low"));
        assert_eq!(image(64).fits(reference, 2 << 30), Err("deploy.disk_low"));
        assert_eq!(image(MAX_LAYERS).fits(reference, u64::MAX), Err(REFUSED));
    }

    #[tokio::test]
    async fn only_the_configuration_and_layers_are_kept_and_the_name_is_ours() {
        let (config, layer) = (format!("blobs/sha256/{}", "a".repeat(64)), format!("blobs/sha256/{}", "b".repeat(64)));
        let manifest = json!([{ "Config": config, "RepoTags": ["busybox:1.36"], "Layers": [layer] }]).to_string();
        let good = [
            ("blobs/", b'5', &b""[..]),
            (config.as_str(), b'0', b"{}"),
            (layer.as_str(), b'0', b"layer"),
            ("index.json", b'0', b"{\"annotations\":\"busybox:1.36\"}"),
            ("manifest.json", b'0', manifest.as_bytes()),
        ];
        let (_dir, image) = read(&tar(&good)).await.unwrap();
        let reference = "porthmos.invalid/shop/prod/web:1";
        let mut written = Vec::new();
        image.write(reference, &mut written).await.unwrap();
        assert_eq!(written.len() as u64, image.length(reference).unwrap());
        let text = String::from_utf8_lossy(&written);
        assert!(text.contains(reference) && !text.contains("busybox"), "{text}");

        // A link, a path of its own, an extension header, a second entry of a name, a blob that is not there.
        for bad in [
            ("blobs/sha256/x", b'0'),
            ("../manifest.json", b'0'),
            ("/etc/passwd", b'0'),
            (layer.as_str(), b'0'),
            ("link", b'2'),
            ("hard", b'1'),
            ("pax", b'x'),
            ("long", b'L'),
            ("other/", b'5'),
        ] {
            let mut entries = good.to_vec();
            entries.push((bad.0, bad.1, b"x"));
            assert_eq!(read(&tar(&entries)).await.err(), Some(REFUSED), "{bad:?}");
        }
        assert_eq!(read(&tar(&good[..2])).await.err(), Some(REFUSED), "no manifest");
        let mut missing = good.to_vec();
        missing.remove(2);
        assert_eq!(read(&tar(&missing)).await.err(), Some(REFUSED), "a layer is missing");
        let whole = tar(&good);
        assert_eq!(read(&whole[..whole.len() - 1500]).await.err(), Some(REFUSED), "cut off");
        // A size larger than what there is.
        let mut short = entry(&config, 1 << 30).to_vec();
        short.extend_from_slice(b"x");
        assert_eq!(read(&short).await.err(), Some(REFUSED));
    }
}
