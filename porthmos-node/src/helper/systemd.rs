//! The services list, asked of systemd over the system D-Bus with two fixed calls that take no arguments.
//! Spoken by hand: it keeps a D-Bus library out of a root process and `systemctl` out of its sandbox.

use std::{io, path::Path};

use porthmos_monitor::MAX_UNITS;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

pub(super) const BUS: &str = "/run/dbus/system_bus_socket";
/// The most one answer may take.
const MESSAGE_BYTES: usize = 4 << 20;
/// Signals that may come before an answer.
const MESSAGES: usize = 64;
const TEXT_BYTES: usize = 256;

/// systemd's loaded services and its installed unit files.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Services {
    pub units: Vec<Unit>,
    pub files: Vec<UnitFile>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unit {
    pub name: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitFile {
    pub name: String,
    pub state: String,
}

fn bad() -> io::Error {
    io::Error::other("D-Bus did not answer as expected")
}

pub(super) async fn services(bus: &Path) -> io::Result<Services> {
    let mut stream = UnixStream::connect(bus).await?;
    let uid = nix::unistd::geteuid().to_string();
    let uid: String = uid.bytes().map(|byte| format!("{byte:02x}")).collect();
    stream.write_all(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes()).await?;
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        if line.len() > TEXT_BYTES {
            return Err(bad());
        }
        line.push(stream.read_u8().await?);
    }
    if !line.starts_with(b"OK ") {
        return Err(bad());
    }
    stream.write_all(b"BEGIN\r\n").await?;
    let daemon = "org.freedesktop.DBus";
    ask(&mut stream, 1, ["/org/freedesktop/DBus", daemon, "Hello", daemon]).await?;
    let (path, to) = ("/org/freedesktop/systemd1", "org.freedesktop.systemd1");
    let manager = "org.freedesktop.systemd1.Manager";
    let units = ask(&mut stream, 2, [path, manager, "ListUnits", to]).await?;
    let files = ask(&mut stream, 3, [path, manager, "ListUnitFiles", to]).await?;
    Ok(Services { units: listed_units(&units)?, files: listed_files(&files)? })
}

/// A method call without arguments: path, interface, member and destination.
fn call(serial: u32, parts: [&str; 4]) -> Vec<u8> {
    let mut message = vec![b'l', 1, 0, 1, 0, 0, 0, 0];
    message.extend(serial.to_le_bytes());
    message.extend([0; 4]);
    for (value, (field, kind)) in parts.into_iter().zip([(1, b'o'), (2, b's'), (3, b's'), (6, b's')]) {
        message.resize(message.len().next_multiple_of(8), 0);
        message.extend([field, 1, kind, 0]);
        message.extend((value.len() as u32).to_le_bytes());
        message.extend(value.as_bytes());
        message.push(0);
    }
    let fields = (message.len() - 16) as u32;
    message[12..16].copy_from_slice(&fields.to_le_bytes());
    message.resize(message.len().next_multiple_of(8), 0);
    message
}

/// Calls, and gives the body of the answer.
async fn ask(stream: &mut UnixStream, serial: u32, parts: [&str; 4]) -> io::Result<Vec<u8>> {
    stream.write_all(&call(serial, parts)).await?;
    for _ in 0..MESSAGES {
        let mut message = vec![0; 16];
        stream.read_exact(&mut message).await?;
        // The bus and systemd answer in the machine's own order.
        if message[0] != b'l' {
            return Err(bad());
        }
        let mut header = Cursor { data: &message, at: 4 };
        let body = header.u32()? as usize;
        header.at = 12;
        let fields = header.u32()? as usize;
        if body > MESSAGE_BYTES || fields > MESSAGE_BYTES {
            return Err(bad());
        }
        let start = (16 + fields).next_multiple_of(8);
        message.resize(start + body, 0);
        stream.read_exact(&mut message[16..]).await?;
        // 2 is a return and 3 an error; the rest are signals.
        if matches!(message[1], 2 | 3) && reply_serial(&message[..16 + fields])? == Some(serial) {
            if message[1] == 3 {
                return Err(io::Error::other("D-Bus answered with an error"));
            }
            return Ok(message.split_off(start));
        }
    }
    Err(bad())
}

fn reply_serial(header: &[u8]) -> io::Result<Option<u32>> {
    let mut at = Cursor { data: header, at: 16 };
    while at.at < header.len() {
        at.align(8);
        let field = at.u8()?;
        match at.signature()? {
            b"u" => {
                let value = at.u32()?;
                if field == 5 {
                    return Ok(Some(value));
                }
            }
            b"s" | b"o" => drop(at.string()?),
            b"g" => drop(at.signature()?),
            _ => return Err(bad()),
        }
    }
    Ok(None)
}

/// Reads the D-Bus types used here, never past the end.
struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn align(&mut self, to: usize) {
        self.at = self.at.next_multiple_of(to);
    }

    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or_else(bad)?;
        let taken = self.data.get(self.at..end).ok_or_else(bad)?;
        self.at = end;
        Ok(taken)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> io::Result<u32> {
        self.align(4);
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| bad())?))
    }

    /// A string or an object path.
    fn string(&mut self) -> io::Result<String> {
        let length = self.u32()? as usize;
        let text = String::from_utf8_lossy(self.take(length)?).into_owned();
        self.take(1)?;
        Ok(text)
    }

    fn signature(&mut self) -> io::Result<&'a [u8]> {
        let length = self.u8()? as usize;
        let text = self.take(length)?;
        self.take(1)?;
        Ok(text)
    }

    /// Hands every element of an array of structs to `each`.
    fn structs(&mut self, mut each: impl FnMut(&mut Self) -> io::Result<()>) -> io::Result<()> {
        let length = self.u32()? as usize;
        self.align(8);
        let end = self.at.checked_add(length).filter(|end| *end <= self.data.len()).ok_or_else(bad)?;
        while self.at < end {
            self.align(8);
            each(self)?;
        }
        Ok(())
    }
}

fn short(text: String) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .scan(0, |bytes, c| {
            *bytes += c.len_utf8();
            (*bytes <= TEXT_BYTES).then_some(c)
        })
        .collect()
}

/// A service's name that can be shown as it is.
fn service(name: &str) -> bool {
    name.ends_with(".service")
        && name.len() <= TEXT_BYTES
        && !name.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// The services of `ListUnits`' `a(ssssssouso)`, in `systemctl`'s order and as many as the desktop lists.
fn listed_units(body: &[u8]) -> io::Result<Vec<Unit>> {
    let mut units = Vec::new();
    Cursor { data: body, at: 0 }.structs(|at| {
        let [name, description, load, active, sub] =
            [at.string()?, at.string()?, at.string()?, at.string()?, at.string()?];
        at.string()?;
        at.string()?;
        at.u32()?;
        at.string()?;
        at.string()?;
        if service(&name) {
            let [description, load, active, sub] = [description, load, active, sub].map(short);
            units.push(Unit { name, load, active, sub, description });
        }
        Ok(())
    })?;
    units.sort_by(|a, b| a.name.cmp(&b.name));
    // One more than is shown, so the reader can tell that some were left out.
    units.truncate(MAX_UNITS + 1);
    Ok(units)
}

/// The services of `ListUnitFiles`' `a(ss)`, a path and a state each.
fn listed_files(body: &[u8]) -> io::Result<Vec<UnitFile>> {
    let mut files = Vec::new();
    Cursor { data: body, at: 0 }.structs(|at| {
        let (path, state) = (at.string()?, at.string()?);
        let name = path.rsplit('/').next().unwrap_or_default();
        if service(name) {
            files.push(UnitFile { name: name.to_owned(), state: short(state) });
        }
        Ok(())
    })?;
    files.sort_by(|a, b| a.name.cmp(&b.name));
    files.truncate(2 * MAX_UNITS + 1);
    Ok(files)
}
