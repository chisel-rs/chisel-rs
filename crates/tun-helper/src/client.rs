//! The unprivileged side: ask the helper for a TUN, and get its descriptor.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;

use crate::fdpass::recv_with_fd;
use crate::protocol::{Cidr, Command, Frames, PROTOCOL_VERSION, Reply};

/// What a helper said to `hello`: the protocol it speaks and what it offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub version: u32,
    /// It opens TUNs that carry offloaded frames (`vnet-hdr`).
    pub vnet_hdr: bool,
}

/// A connection to the helper. Each call is one command and waits for its reply.
#[derive(Debug)]
pub struct Helper {
    stream: Mutex<UnixStream>,
}

impl Helper {
    /// Connect to the helper's socket.
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Helper> {
        Ok(Helper::from_stream(UnixStream::connect(path)?))
    }

    /// A helper over an already connected stream (a test's socketpair).
    pub fn from_stream(stream: UnixStream) -> Helper {
        Helper {
            stream: Mutex::new(stream),
        }
    }

    /// Have the helper create the TUN `name` with `mtu`, and return its descriptor, which
    /// carries one packet per read and write. Any helper can.
    pub fn open_tun(&self, name: &str, mtu: u32) -> io::Result<OwnedFd> {
        self.open_framed(name, mtu, Frames::Plain)
    }

    /// Have the helper create the TUN `name` with `mtu` opened with `IFF_VNET_HDR`, and return
    /// its descriptor, whose frames lead with a `virtio_net_hdr` and may be large TCP packets.
    /// A helper too old to do so is asked nothing but `hello`, and the error says to upgrade it.
    pub fn open_tun_offloaded(&self, name: &str, mtu: u32) -> io::Result<OwnedFd> {
        if !self.hello()?.vnet_hdr {
            return Err(io::Error::other(
                "the helper does not offer offloaded frames: upgrade chisel-tun-helper",
            ));
        }
        self.open_framed(name, mtu, Frames::VnetHdr)
    }

    /// Ask which protocol the helper speaks and what it offers. A helper of protocol 1 knew no
    /// `hello`: the error says to upgrade it.
    pub fn hello(&self) -> io::Result<Hello> {
        let command = Command::Hello {
            version: PROTOCOL_VERSION,
        };
        let words = match self.raw_reply(&command.encode()) {
            Ok((_, words)) => words,
            Err(e) if e.to_string().contains("unknown command") => {
                return Err(io::Error::other(
                    "the helper speaks protocol 1, without offloaded frames: upgrade chisel-tun-helper",
                ));
            }
            Err(e) => return Err(e),
        };
        let mut words = words.split(' ');
        let version = words
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| io::Error::other("the helper's hello is not a version"))?;
        if version != PROTOCOL_VERSION {
            return Err(io::Error::other(format!(
                "the helper speaks protocol {version}, not {PROTOCOL_VERSION}: \
                 use a client and helper of the same protocol"
            )));
        }
        let vnet_hdr = words.any(|w| Some(w) == Frames::VnetHdr.word());
        Ok(Hello { version, vnet_hdr })
    }

    /// Open the TUN framed as `frames`, refusing a descriptor whose reply names another mode.
    fn open_framed(&self, name: &str, mtu: u32, frames: Frames) -> io::Result<OwnedFd> {
        let command = Command::OpenTun {
            name: name.into(),
            mtu,
            frames,
        };
        let (fd, words) = self.raw_reply(&command.encode())?;
        let want = frames.word().unwrap_or_default();
        if words != want || fd.is_none() {
            // The helper recorded the TUN for this connection: free the name (best effort).
            let _ = self.close(name);
        }
        if words != want {
            let mode = |w: &str| {
                if w.is_empty() {
                    "plain".to_string()
                } else {
                    w.to_string()
                }
            };
            return Err(io::Error::other(format!(
                "the helper's descriptor is in frame mode {}, not {}",
                mode(&words),
                mode(want)
            )));
        }
        fd.ok_or_else(|| io::Error::other("the helper sent no descriptor"))
    }

    /// Give the TUN `name` an address.
    pub fn add_addr(&self, name: &str, cidr: Cidr) -> io::Result<()> {
        self.simple(Command::Addr {
            name: name.into(),
            cidr,
        })
    }

    pub fn add_route(&self, name: &str, prefix: Cidr) -> io::Result<()> {
        self.simple(Command::RouteAdd {
            name: name.into(),
            prefix,
        })
    }

    pub fn remove_route(&self, name: &str, prefix: Cidr) -> io::Result<()> {
        self.simple(Command::RouteDel {
            name: name.into(),
            prefix,
        })
    }

    /// Remove the routes the helper added for `name` and forget it; the device itself goes when
    /// the descriptor is closed.
    pub fn close(&self, name: &str) -> io::Result<()> {
        self.simple(Command::Close { name: name.into() })
    }

    /// Switch the TUN's own IPv4 forwarding on or off (needs the helper's `--allow-nat`).
    pub fn forward(&self, name: &str, on: bool) -> io::Result<()> {
        self.simple(Command::Forward {
            name: name.into(),
            on,
        })
    }

    /// Masquerade traffic from `prefix` that came in on the TUN as it leaves through `oif`
    /// (needs the helper's `--allow-nat` and `--nat-out`).
    pub fn nat(&self, name: &str, prefix: Cidr, oif: &str) -> io::Result<()> {
        self.simple(Command::Nat {
            name: name.into(),
            prefix,
            oif: oif.into(),
        })
    }

    fn simple(&self, command: Command) -> io::Result<()> {
        self.raw(&command.encode()).map(drop)
    }

    /// Send `line` as it is (newline included) and return the descriptor of the helper's reply,
    /// if it came with one. An `err` reply is an error.
    pub fn raw(&self, line: &str) -> io::Result<Option<OwnedFd>> {
        self.raw_reply(line).map(|(fd, _)| fd)
    }

    /// [`Helper::raw`], with the words of the `ok` (empty for a bare `ok`).
    pub fn raw_reply(&self, line: &str) -> io::Result<(Option<OwnedFd>, String)> {
        let stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        io::Write::write_all(&mut &*stream, line.as_bytes())?;
        // A descriptor arrives with the first byte of its reply, so read byte by byte.
        let (mut reply, mut fd) = (Vec::new(), None);
        loop {
            let mut byte = [0u8; 1];
            let (n, got) = recv_with_fd(&stream, &mut byte)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            fd = fd.or(got);
            if byte[0] == b'\n' {
                break;
            }
            reply.push(byte[0]);
            if reply.len() > crate::protocol::MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "reply too long"));
            }
        }
        let reply = String::from_utf8_lossy(&reply);
        match Reply::parse(&reply).map_err(io::Error::other)? {
            Reply::Ok => Ok((fd, String::new())),
            Reply::OkWith(words) => Ok((fd, words)),
            Reply::Err(why) => Err(io::Error::other(why)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fdpass::send_with_fd;
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::thread;

    /// A helper that answers each line with `answer(line)`: the reply line, and whether a
    /// descriptor goes with it. It records the lines it was sent.
    fn scripted(
        answer: fn(&str) -> (&'static str, bool),
    ) -> (Helper, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
        let (client, server) = UnixStream::pair().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let record = lines.clone();
        let handle = thread::spawn(move || {
            let mut writer = server.try_clone().unwrap();
            for line in BufReader::new(server).lines() {
                let line = line.unwrap();
                let (reply, with_fd) = answer(&line);
                record.lock().unwrap().push(line);
                let reply = format!("{reply}\n");
                if with_fd {
                    let (device, _other) = UnixStream::pair().unwrap();
                    send_with_fd(&writer, reply.as_bytes(), device.as_raw_fd()).unwrap();
                } else {
                    writer.write_all(reply.as_bytes()).unwrap();
                }
            }
        });
        (Helper::from_stream(client), lines, handle)
    }

    /// The helper of protocol 1 knew no `hello` and no frame modes.
    fn protocol_1(line: &str) -> (&'static str, bool) {
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["open-tun", _, _] => ("ok", true),
            ["open-tun", ..] => ("err open-tun takes a name and an mtu", false),
            _ => ("err unknown command", false),
        }
    }

    /// crs-6jii: a client that wants offloaded frames from a helper too old to give them says
    /// so, and never sends it a command it would read another way.
    #[test]
    fn an_older_helper_refuses_offload_by_name_and_is_not_asked_to_open() {
        let (helper, lines, handle) = scripted(protocol_1);
        let error = helper
            .open_tun_offloaded("chisel0", 1400)
            .unwrap_err()
            .to_string();
        assert!(error.contains("upgrade chisel-tun-helper"), "{error}");
        drop(helper);
        handle.join().unwrap();
        assert_eq!(lines.lock().unwrap().as_slice(), ["hello 2"]);
    }

    /// The default is unchanged: a plain TUN needs no `hello`, so a newer client still works
    /// with an older helper.
    #[test]
    fn a_plain_tun_still_opens_on_an_older_helper() {
        let (helper, lines, handle) = scripted(protocol_1);
        helper.open_tun("chisel0", 1400).unwrap();
        drop(helper);
        handle.join().unwrap();
        assert_eq!(lines.lock().unwrap().as_slice(), ["open-tun chisel0 1400"]);
    }

    /// A descriptor whose reply names a frame mode other than the one asked for is refused
    /// (and closed), so the client never reads offloaded frames as plain packets, or back.
    #[test]
    fn a_descriptor_in_the_other_frame_mode_is_refused() {
        let (helper, _lines, handle) = scripted(|line| match line {
            "hello 2" => ("ok 2 vnet-hdr", false),
            "open-tun chisel0 1400" => ("ok vnet-hdr", true),
            "open-tun chisel1 1400 vnet-hdr" => ("ok", true),
            _ => ("err unexpected", false),
        });
        let plain = helper.open_tun("chisel0", 1400).unwrap_err().to_string();
        assert!(plain.contains("frame mode"), "{plain}");
        let offloaded = helper
            .open_tun_offloaded("chisel1", 1400)
            .unwrap_err()
            .to_string();
        assert!(offloaded.contains("frame mode"), "{offloaded}");
        drop(helper);
        handle.join().unwrap();
    }

    /// crs-6jii review: a hello naming another version is not taken for protocol 2.
    #[test]
    fn a_hello_of_another_version_is_refused() {
        let (helper, lines, handle) = scripted(|line| match line {
            "hello 2" => ("ok 3 vnet-hdr", false),
            _ => ("ok vnet-hdr", true),
        });
        let error = helper
            .open_tun_offloaded("chisel0", 1400)
            .unwrap_err()
            .to_string();
        assert!(error.contains("protocol 3"), "{error}");
        drop(helper);
        handle.join().unwrap();
        assert_eq!(lines.lock().unwrap().as_slice(), ["hello 2"]);
    }

    /// crs-6jii review: a descriptor the client refuses is closed on the helper too, so the
    /// name is free to ask for again.
    #[test]
    fn a_refused_descriptor_frees_its_name_on_the_helper() {
        let (helper, lines, handle) = scripted(|line| match line {
            "open-tun chisel0 1400" => ("ok vnet-hdr", true),
            "close chisel0" => ("ok", false),
            _ => ("err unexpected", false),
        });
        helper.open_tun("chisel0", 1400).unwrap_err();
        drop(helper);
        handle.join().unwrap();
        assert_eq!(
            lines.lock().unwrap().as_slice(),
            ["open-tun chisel0 1400", "close chisel0"]
        );
    }

    /// A helper that speaks protocol 2 but does not offer offloaded frames is not asked for them.
    #[test]
    fn a_helper_without_offloaded_frames_is_not_asked_for_them() {
        let (helper, lines, handle) = scripted(|line| match line {
            "hello 2" => ("ok 2", false),
            _ => ("err unexpected", false),
        });
        let error = helper
            .open_tun_offloaded("chisel0", 1400)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not offer offloaded frames"), "{error}");
        drop(helper);
        handle.join().unwrap();
        assert_eq!(lines.lock().unwrap().as_slice(), ["hello 2"]);
    }
}
