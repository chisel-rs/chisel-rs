//! A user-owned TUN on Linux as the VPN's packet device (decision 0007 §8, crs-10g.4): an
//! admin creates the device once, and the client opens it by name with no privileges and
//! carries its packets. Needs the `vpn` cargo feature.
//!
//! **One-time setup, as root** (the TUN then belongs to `<user>` and outlives the client):
//!
//! ```text
//! sudo ip tuntap add dev tun7 mode tun user <user>
//! sudo ip link set dev tun7 up
//! ```
//!
//! The client then needs no privileges: [`Tun::open`] attaches to `tun7`, and
//! [`Tun::into_device`] gives the [`PacketDevice`] for [`VpnConfig::new`]. The addresses,
//! routes and MTU come from the server's [`VpnSetup`] on each connection and are applied by
//! whoever owns the device's network configuration: [`Tun::setup_commands`] lists the
//! `ip` commands, and [`Tun::mtu_warning`] says when the device's MTU is above what the
//! server grants.
//!
//! **Routes and the server's own address.** Route the networks the server granted through the
//! TUN, never the server's own address: the tunnel's carrier connection to it must keep going
//! out of the normal network, or the VPN's packets would loop into the VPN. With a granted
//! `0.0.0.0/0`, first add `sudo ip route add <server-ip>/32 via <your-gateway>`.
//!
//! **TCP over TCP.** The carrier is a TCP (or TLS) connection, so a TCP connection inside the
//! VPN is TCP over TCP. The client's TCP stack terminates it and carries the bytes as a flow
//! (decision 0007 §1), so what crosses the tunnel is the stream, not retransmitting
//! packets; only UDP and ICMP are carried as packets.

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinHandle;

use super::gso::{self, VNET_HDR_LEN, VnetHdr};

/// Waits until the peer of `socket` closes its end, or the socket fails, without reading
/// anything it sends (`poll` for `POLLRDHUP`): how the TUN helper's connection is watched while
/// its replies go to the commands ([`super::TunHelper::closed`]). An interrupt is an
/// [`io::ErrorKind::Interrupted`] error, to wait again.
pub(super) fn hang_up(socket: &UnixStream) -> io::Result<()> {
    let mut watched = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: `watched` is one initialised `pollfd`, valid through the call, for a descriptor
    // `socket` keeps open; `poll` only writes its `revents`.
    if unsafe { libc::poll(&mut watched, 1, -1) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive up to `buf.len()` bytes from `socket` and the descriptors that came with them
/// (`SCM_RIGHTS`): how the TUN helper hands a TUN over ([`super::TunHelper`]). Every
/// descriptor that came is taken into an `OwnedFd`, so none leaks, and the caller decides how
/// many it accepts.
pub(super) fn recv_with_fd(
    socket: &UnixStream,
    buf: &mut [u8],
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut control = [0u64; 16];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero msghdr is valid (integers and null pointers).
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = loop {
        // SAFETY: `msg` points at `iov` and `control`, both writable and live through the call.
        let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut fds = Vec::new();
    // SAFETY: the kernel filled `control` with the headers CMSG_NXTHDR walks, and each SCM_RIGHTS descriptor is new and owned by this process, taken once.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for i in 0..bytes / std::mem::size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other("descriptors were truncated"));
    }
    Ok((n, fds))
}
/// Send `bytes` on `socket` with `fds` as one `SCM_RIGHTS` message: a test's stand-in for the
/// TUN helper's side.
#[cfg(test)]
pub(super) fn send_with_fds(socket: &UnixStream, bytes: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let mut control = vec![0u64; 64 + fds.len()];
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: an all-zero msghdr is valid (integers and null pointers).
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        let len = std::mem::size_of_val(fds) as u32;
        msg.msg_control = control.as_mut_ptr().cast();
        // SAFETY: CMSG_SPACE only computes a size.
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(len) } as _;
        // SAFETY: `control` is larger than CMSG_SPACE(len) and aligned for cmsghdr; the header
        // and its data are written inside it.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(len) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                fds.len(),
            );
        }
    }
    // SAFETY: `msg` points at `iov` and `control`, both live through the call.
    match unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) } {
        n if n >= 0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}
use super::{DeviceEnd, PacketDevice, VpnSetup, packet_device};

/// `IFF_VNET_HDR`: each frame leads with a `virtio_net_hdr`, so it may be a large TCP packet.
const IFF_VNET_HDR: i16 = 0x4000;
/// `_IOW('T', 208, int)`: which offloads the device may hand over (and take).
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
/// `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`: partial checksums, and large IPv4 and IPv6 TCP packets.
const OFFLOADS: libc::c_ulong = 0x1 | 0x2 | 0x4;
/// How many packets the writer takes from the stack at a time to merge into frames.
const WRITE_BATCH: usize = 64;

/// The longest interface name: `IFNAMSIZ` is 16, with the terminating NUL.
const MAX_NAME: usize = 15;

/// Why a TUN could not be opened; `Display` says what to run.
#[derive(Debug)]
#[non_exhaustive]
pub enum TunError {
    /// The name cannot be an interface name.
    InvalidName { name: String, why: &'static str },
    /// `/dev/net/tun` does not exist: the `tun` kernel module is not loaded.
    NoTunModule(io::Error),
    /// The kernel refused: the device does not exist, or is not the user's (`node` false),
    /// or `/dev/net/tun` itself is not accessible (`node` true).
    PermissionDenied { name: String, node: bool },
    /// Another process has the device open: a TUN has one reader.
    Busy { name: String },
    /// A descriptor handed over is not a TUN opened without packet information (the helper's
    /// `open_tun` and `ip tuntap` devices are).
    NotATun { fd: RawFd },
    /// Any other failure.
    Io { name: String, error: io::Error },
}

impl fmt::Display for TunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunError::InvalidName { name, why } => write!(f, "invalid TUN name {name:?}: {why}"),
            TunError::NoTunModule(error) => write!(
                f,
                "cannot open /dev/net/tun: {error}; load the tun module with `sudo modprobe tun`"
            ),
            TunError::PermissionDenied { name, node: true } => write!(
                f,
                "cannot open TUN {name}: /dev/net/tun is not accessible to you; an admin can run \
                 `sudo chmod 0666 /dev/net/tun`"
            ),
            TunError::PermissionDenied { name, node: false } => write!(
                f,
                "cannot open TUN {name}: it does not exist, or is not owned by you. An admin \
                 creates it once: `sudo ip tuntap add dev {name} mode tun user $USER` and \
                 `sudo ip link set dev {name} up`"
            ),
            TunError::Busy { name } => write!(
                f,
                "cannot open TUN {name}: {name} is in use by another process (a TUN device has \
                 one reader)"
            ),
            TunError::NotATun { fd } => write!(
                f,
                "fd {fd} is not a TUN device opened without packet information: pass the \
                 descriptor of a TUN (the TUN helper's open-tun, or `ip tuntap`)"
            ),
            TunError::Io { name, error } => write!(f, "cannot open TUN {name}: {error}"),
        }
    }
}

impl std::error::Error for TunError {}

/// Which step of opening failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Opening `/dev/net/tun`.
    Control,
    /// Attaching to the named device (`TUNSETIFF`).
    Attach,
}

/// The error for `error` at `stage` of opening `name`.
fn explain(name: &str, stage: Stage, error: io::Error) -> TunError {
    let name = name.to_owned();
    match (stage, error.raw_os_error()) {
        (Stage::Control, Some(libc::ENOENT)) => TunError::NoTunModule(error),
        (Stage::Control, Some(libc::EACCES | libc::EPERM)) => {
            TunError::PermissionDenied { name, node: true }
        }
        (Stage::Attach, Some(libc::EACCES | libc::EPERM)) => {
            TunError::PermissionDenied { name, node: false }
        }
        (_, Some(libc::EBUSY)) => TunError::Busy { name },
        _ => TunError::Io { name, error },
    }
}

/// `name` is usable as an interface name.
fn check_name(name: &str) -> Result<(), TunError> {
    let invalid = |why| TunError::InvalidName {
        name: name.to_owned(),
        why,
    };
    if name.is_empty() {
        Err(invalid("it is empty"))
    } else if name.len() > MAX_NAME {
        Err(invalid("it is longer than 15 bytes"))
    } else if name
        .chars()
        .any(|c| c == '/' || c == '\0' || c.is_whitespace())
    {
        Err(invalid("it has a slash, a space or a control character"))
    } else {
        Ok(())
    }
}

/// The `ip` commands that apply `setup` to the TUN `name`, whose MTU is `tun_mtu`:
/// addresses, the MTU when the device's is above the packet channel's, then routes.
fn commands(name: &str, tun_mtu: usize, setup: &VpnSetup) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(a) = setup.address4 {
        lines.push(format!("ip addr add {a}/32 dev {name}"));
    }
    if let Some(a) = setup.address6 {
        lines.push(format!("ip addr add {a}/128 dev {name}"));
    }
    if tun_mtu > setup.mtu {
        lines.push(format!("ip link set dev {name} mtu {}", setup.mtu));
    }
    for route in &setup.routes {
        lines.push(format!("ip route add {route} dev {name}"));
    }
    lines
}

/// A warning when the device's MTU is above what the packet channel carries.
fn mtu_warning(name: &str, tun_mtu: usize, granted: usize) -> Option<String> {
    (tun_mtu > granted).then(|| {
        format!(
            "TUN {name} has MTU {tun_mtu} but the VPN carries {granted}; packets above that are \
             dropped: run `sudo ip link set dev {name} mtu {granted}`"
        )
    })
}

/// `struct ifreq`: a name and a 24-byte union.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    data: [u8; 24],
}

impl IfReq {
    fn new(name: &str) -> IfReq {
        let mut req = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        req
    }
}

/// The flags and interface name of the TUN on `fd` (`TUNGETIFF`); `None` when `fd` is not a TUN.
fn tun_flags(fd: &OwnedFd) -> Option<(i16, String)> {
    let mut req = IfReq::new("");
    // SAFETY: `req` is a valid, initialised `struct ifreq` for this ioctl; on a descriptor that
    // is not a TUN it fails and the result is not read.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF as _, &mut req) } < 0 {
        return None;
    }
    let len = req.name.iter().position(|b| *b == 0).unwrap_or(MAX_NAME);
    let name = String::from_utf8_lossy(&req.name[..len]).into_owned();
    Some((i16::from_ne_bytes([req.data[0], req.data[1]]), name))
}

/// Whether the TUN the kernel describes by `flags` and its interface name `kernel` can be this
/// client's packet device: a TUN (not a TAP), without packet information, and the interface
/// `want` when one was asked for. `Ok` says whether its frames lead with a `virtio_net_hdr`.
fn check_tun(flags: i16, kernel: &str, want: Option<&str>) -> Result<bool, String> {
    if flags & libc::IFF_TUN as i16 == 0 {
        return Err(format!("{kernel} is not a TUN device"));
    }
    if flags & libc::IFF_NO_PI as i16 == 0 {
        return Err(format!("TUN {kernel} carries packet information"));
    }
    if let Some(want) = want.filter(|w| *w != kernel) {
        return Err(format!("the descriptor is TUN {kernel}, not {want}"));
    }
    Ok(flags & IFF_VNET_HDR != 0)
}

/// An opened TUN device, not yet carrying packets.
#[derive(Debug)]
pub struct Tun {
    name: String,
    mtu: usize,
    fd: OwnedFd,
    /// The descriptor carries a `virtio_net_hdr` before each packet (`IFF_VNET_HDR`).
    vnet: bool,
}

impl Tun {
    /// Attach to the existing TUN `name`, which an admin made for this user, with no
    /// privileges. Packets carry no packet-information header.
    pub fn open(name: &str) -> Result<Tun, TunError> {
        Tun::open_with(name, false)
    }

    /// [`Tun::open`], asking for `IFF_VNET_HDR` when `vnet`.
    fn open_with(name: &str, vnet: bool) -> Result<Tun, TunError> {
        check_name(name)?;
        // SAFETY: the path is a NUL-terminated C string literal, and the flags are plain
        // `open(2)` flags; the result is checked before it is used.
        let raw = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(explain(name, Stage::Control, io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut req = IfReq::new(name);
        let mut flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
        if vnet {
            flags |= IFF_VNET_HDR;
        }
        req.data[..2].copy_from_slice(&flags.to_ne_bytes());
        // SAFETY: `req` is a valid, initialised `struct ifreq` for this ioctl.
        let attached = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, &mut req) };
        if attached < 0 {
            return Err(explain(name, Stage::Attach, io::Error::last_os_error()));
        }
        let mtu = interface_mtu(name).unwrap_or(1500);
        // `from_fd` sees `IFF_VNET_HDR` on the descriptor and sets the offloads once.
        Tun::from_fd(name, mtu, fd).map_err(|error| TunError::Io {
            name: name.to_owned(),
            error,
        })
    }

    /// This device, which was attached with `IFF_VNET_HDR`, as one that carries offloaded
    /// frames: the kernel is told it may hand over large TCP packets. If it refuses, the
    /// frames still lead with the header (so the device stays `vnet`), and every one is a
    /// plain packet.
    fn with_offload(self) -> Tun {
        // SAFETY: `TUNSETOFFLOAD` takes its flags by value; the descriptor is ours.
        unsafe { libc::ioctl(self.fd.as_raw_fd(), TUNSETOFFLOAD as _, OFFLOADS) };
        Tun { vnet: true, ..self }
    }

    /// A device over `fd`, an open TUN without a packet-information header: the descriptor
    /// the TUN helper's `open_tun` or `open_tun_offloaded` returns, for the `name` and `mtu`
    /// it was asked for. The client takes the descriptor. The kernel says whether the TUN was
    /// opened with `IFF_VNET_HDR`; if so, the device carries offloaded frames, so they are
    /// never read as plain packets. A test double is a datagram socket (plain packets).
    pub fn from_fd(name: &str, mtu: usize, fd: OwnedFd) -> io::Result<Tun> {
        non_blocking(&fd)?;
        // A descriptor that is no TUN at all (a test double's socket) carries plain packets.
        let vnet = match tun_flags(&fd) {
            None => false,
            Some((flags, kernel)) => check_tun(flags, &kernel, Some(name))
                .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?,
        };
        let tun = Tun {
            name: name.to_owned(),
            mtu,
            fd,
            vnet: false,
        };
        Ok(if vnet { tun.with_offload() } else { tun })
    }

    /// A device over `fd` like [`Tun::from_fd`], but one that carries a `virtio_net_hdr`
    /// before each packet (`IFF_VNET_HDR`), so a frame may be a large TCP packet (GSO).
    pub fn from_vnet_fd(name: &str, mtu: usize, fd: OwnedFd) -> io::Result<Tun> {
        Ok(Tun {
            vnet: true,
            ..Tun::from_fd(name, mtu, fd)?
        })
    }

    /// Attach to the existing TUN `name` like [`Tun::open`], asking the kernel for batched,
    /// offloaded frames (`IFF_VNET_HDR`, TSO). A kernel or device that refuses gives the plain
    /// device, as `open` does; [`Tun::offloaded`] says which.
    pub fn open_offloaded(name: &str) -> Result<Tun, TunError> {
        match Tun::open_with(name, true) {
            Err(TunError::Io { error, .. }) if error.raw_os_error() == Some(libc::EINVAL) => {
                Tun::open(name)
            }
            opened => opened,
        }
    }

    /// Whether this device carries offloaded frames (large TCP packets with a header).
    pub fn offloaded(&self) -> bool {
        self.vnet
    }

    /// A device over descriptor `fd`, which a launcher passed down (`--vpn-tun-fd`): the
    /// name and MTU are asked of the kernel. The client works on a duplicate, so `fd` stays
    /// the caller's. `fd` must be a TUN opened without packet information.
    pub fn from_inherited_fd(fd: RawFd) -> Result<Tun, TunError> {
        let io = |error| TunError::Io {
            name: format!("fd {fd}"),
            error,
        };
        // SAFETY: `F_DUPFD_CLOEXEC` only reads `fd` and returns a new descriptor or -1.
        let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if raw < 0 {
            return Err(io(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a descriptor this call just made, which nothing else owns.
        let own = unsafe { OwnedFd::from_raw_fd(raw) };
        let Some((flags, name)) = tun_flags(&own) else {
            return Err(TunError::NotATun { fd });
        };
        check_tun(flags, &name, None).map_err(|_| TunError::NotATun { fd })?;
        let mtu = interface_mtu(&name).unwrap_or(1500);
        // `from_fd` sees the same flags: a launcher that opened the device with
        // `IFF_VNET_HDR` chose offloaded frames.
        Tun::from_fd(&name, mtu, own).map_err(io)
    }

    /// The device's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The device's MTU, as the admin set it.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// The `ip` commands that apply `setup` to this device (run them as root, or let your
    /// network manager do it): addresses, the MTU when needed, and routes. Never route the
    /// server's own address through the device (see the module docs).
    pub fn setup_commands(&self, setup: &VpnSetup) -> Vec<String> {
        commands(&self.name, self.mtu, setup)
    }

    /// A warning when this device's MTU is above the `setup`'s: packets over the channel's
    /// MTU are dropped.
    pub fn mtu_warning(&self, setup: &VpnSetup) -> Option<String> {
        mtu_warning(&self.name, self.mtu, setup.mtu)
    }

    /// The packet device for [`VpnConfig::new`](super::VpnConfig::new), and the tasks that
    /// move packets between it and this TUN, which stop when dropped. Must be called within
    /// a Tokio runtime.
    pub fn into_device(self, capacity: usize) -> io::Result<(PacketDevice, TunTasks)> {
        let (device, end) = packet_device(capacity);
        let device = device.with_mtu(self.mtu);
        Ok((device, self.pump(end)?))
    }

    /// Move packets between the TUN and `end` until the tasks are dropped, the TUN fails or
    /// the other end of the queues is gone.
    fn pump(self, end: DeviceEnd) -> io::Result<TunTasks> {
        let fd = Arc::new(Device::register(self.fd)?);
        let held = fd.clone();
        let DeviceEnd {
            to_tunnel,
            mut from_tunnel,
        } = end;
        let vnet = self.vnet;
        let reader = {
            let fd = fd.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536 + VNET_HDR_LEN];
                // A read of 0 is the end: after `TunTasks::drop` the descriptor is
                // `/dev/null`, which reads 0 at once, so reading on would spin unaborted.
                while let Ok(n @ 1..) = fd
                    .ready(Interest::READABLE, |raw| read(raw, &mut buf))
                    .await
                {
                    let packets = if vnet {
                        // A frame that cannot be split is dropped, as a packet the engine
                        // cannot parse is.
                        gso::split_frame(&buf[..n]).unwrap_or_default()
                    } else {
                        vec![buf[..n].to_vec()]
                    };
                    for packet in packets {
                        if to_tunnel.send(packet).await.is_err() {
                            return;
                        }
                    }
                }
            })
        };
        let writer = tokio::spawn(async move {
            if vnet {
                write_frames(&fd, from_tunnel).await;
                return;
            }
            while let Some(packet) = from_tunnel.recv().await {
                if fd
                    .ready(Interest::WRITABLE, |raw| write(raw, &packet))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(TunTasks {
            reader,
            writer,
            held: std::panic::AssertUnwindSafe(held),
        })
    }
}

/// The tasks that carry packets between a TUN and a [`PacketDevice`]; dropping them stops it.
#[derive(Debug)]
pub struct TunTasks {
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
    /// Keeps the descriptor number ours until this is dropped, so `drop` can release the
    /// device through it however the tasks have fared. Only its number is used, so an unwind
    /// cannot leave it half-changed: `AssertUnwindSafe` keeps the type `UnwindSafe`.
    held: std::panic::AssertUnwindSafe<Arc<Device>>,
}

/// The TUN's descriptor, and the calls in flight on it (crs-siln). A read or write holds
/// `calls` shared for as long as it is in the kernel, which is short: the descriptor does not
/// block. The release takes it exclusively, so it never points the number elsewhere while a
/// call still holds the device, which would keep the device attached past the drop.
#[derive(Debug)]
struct Device {
    fd: AsyncFd<OwnedFd>,
    calls: std::sync::RwLock<()>,
}

impl Device {
    /// The TUN `fd`, registered with the runtime for reading and writing. It is made
    /// non-blocking here, whoever opened it: a call in flight then never waits in the kernel,
    /// so [`release`](Self::release), which waits for those calls, never waits long.
    fn register(fd: OwnedFd) -> io::Result<Device> {
        non_blocking(&fd)?;
        // SAFETY: the descriptor is owned by `OwnedFd`, which `AsyncFd` keeps open and
        // unchanged until it is dropped.
        let fd =
            unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE | Interest::WRITABLE) }
                .map_err(|e| e.into_parts().1)?;
        Ok(Device {
            fd,
            calls: std::sync::RwLock::new(()),
        })
    }

    /// Run `op` on the descriptor once it is ready for `interest`, again after each spurious
    /// wake-up; `op` runs as a call in flight.
    async fn ready<T>(
        &self,
        interest: Interest,
        mut op: impl FnMut(RawFd) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let mut guard = self.fd.ready(interest).await?;
            let call = self.calls.read().unwrap_or_else(|e| e.into_inner());
            let done = guard.try_io(|inner| op(inner.as_raw_fd()));
            drop(call);
            if let Ok(result) = done {
                return result;
            }
        }
    }

    /// Release the device now: once no call is in flight, point the descriptor number at
    /// `/dev/null`, which closes the TUN here and then. Later calls fail, or read end-of-file.
    fn release(&self) {
        let _quiet = self.calls.write().unwrap_or_else(|e| e.into_inner());
        // SAFETY: a plain `open`; the result is checked, and `dup2` replaces the descriptor
        // number of an `OwnedFd` that this keeps open and that nothing else closes.
        unsafe {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if null >= 0 {
                libc::dup2(null, self.fd.as_raw_fd());
                libc::close(null);
            }
        }
    }
}

impl Drop for TunTasks {
    /// Stop the tasks and release the device now. An abort only takes effect when the runtime
    /// next runs the tasks, and until then they keep the descriptor, so a reopen of the same
    /// device would answer busy. `Device::release` closes the TUN itself here and then, once
    /// no call is in flight on it (crs-siln); the tasks, which `held` keeps clear of a reused
    /// number, fail on their next call, or are gone.
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
        self.held.release();
    }
}

/// Write what the stack sends to a device that takes offloaded frames: up to
/// [`WRITE_BATCH`] packets at a time, merged into frames. A kernel that refuses a large frame
/// gets its packets one at a time from then on.
async fn write_frames(fd: &Device, mut from_tunnel: tokio::sync::mpsc::Receiver<Vec<u8>>) {
    let mut batch = Vec::with_capacity(WRITE_BATCH);
    let mut merge = true;
    while from_tunnel.recv_many(&mut batch, WRITE_BATCH).await > 0 {
        let packets = std::mem::take(&mut batch);
        let frames = if merge {
            gso::coalesce(packets)
        } else {
            gso::unmerged(packets)
        };
        for frame in frames {
            match fd.ready(Interest::WRITABLE, |raw| write(raw, &frame)).await {
                Ok(_) => {}
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) && is_gso(&frame) => {
                    merge = false;
                    for packet in gso::split_frame(&frame).unwrap_or_default() {
                        let plain = gso::unmerged(vec![packet]).remove(0);
                        if fd
                            .ready(Interest::WRITABLE, |raw| write(raw, &plain))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                Err(_) => return,
            }
        }
    }
}

/// `frame` leads with a header that asks for segmentation.
fn is_gso(frame: &[u8]) -> bool {
    VnetHdr::parse(frame).is_some_and(|h| h.gso_type != gso::GSO_NONE)
}

/// Set `O_NONBLOCK` on `fd`.
fn non_blocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: plain fcntl calls on a descriptor the caller owns.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for `buf.len()` bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

fn write(fd: RawFd, packet: &[u8]) -> io::Result<usize> {
    // SAFETY: `packet` is valid for `packet.len()` bytes.
    let n = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// The MTU of interface `name`, from `SIOCGIFMTU`.
fn interface_mtu(name: &str) -> Option<usize> {
    // SAFETY: a datagram socket for the ioctl, closed by `OwnedFd`.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return None;
    }
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut req = IfReq::new(name);
    // SAFETY: `req` is a valid `struct ifreq`.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU as _, &mut req) } < 0 {
        return None;
    }
    let mtu = i32::from_ne_bytes(req.data[..4].try_into().ok()?);
    usize::try_from(mtu).ok().filter(|m| *m > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::{Route, VpnSetup, packet_device};
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    fn setup(mtu: usize) -> VpnSetup {
        VpnSetup {
            address4: Some("100.64.1.2".parse().unwrap()),
            address6: Some("fd00:64::2".parse().unwrap()),
            routes: vec![
                "10.0.0.0/8".parse::<Route>().unwrap(),
                "fd00::/8".parse::<Route>().unwrap(),
            ],
            mtu,
            dns: vec![],
            split: vec![],
            mode: Default::default(),
        }
    }

    fn packet(tag: u8, len: usize) -> Vec<u8> {
        let mut p = vec![tag; len];
        p[0] = 0x45;
        p
    }

    #[test]
    fn names_are_checked_before_the_kernel_is_asked() {
        for ok in ["tun0", "chisel-vpn", "a", "123456789012345"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "1234567890123456", "a/b", "tun 0", "tun\n", "nul\0"] {
            let err = check_name(bad).unwrap_err();
            assert!(
                matches!(err, TunError::InvalidName { .. }),
                "{bad:?}: {err}"
            );
            assert!(err.to_string().starts_with("invalid TUN name"), "{err}");
        }
    }

    /// The errors say what to run: EPERM is a missing device or one that is not the
    /// user's (the kernel cannot tell which to an unprivileged process).
    #[test]
    fn open_errors_say_what_to_run() {
        let eperm = explain(
            "tun7",
            Stage::Attach,
            io::Error::from_raw_os_error(libc::EPERM),
        );
        assert!(
            matches!(eperm, TunError::PermissionDenied { .. }),
            "{eperm}"
        );
        let text = eperm.to_string();
        for want in [
            "cannot open TUN tun7",
            "does not exist, or is not owned by you",
            "sudo ip tuntap add dev tun7 mode tun user $USER",
            "sudo ip link set dev tun7 up",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        let eacces = explain(
            "tun7",
            Stage::Control,
            io::Error::from_raw_os_error(libc::EACCES),
        );
        assert!(eacces.to_string().contains("/dev/net/tun"), "{eacces}");
        let missing = explain(
            "tun7",
            Stage::Control,
            io::Error::from_raw_os_error(libc::ENOENT),
        );
        assert!(matches!(missing, TunError::NoTunModule(_)), "{missing}");
        assert!(
            missing.to_string().contains("sudo modprobe tun"),
            "{missing}"
        );
        let busy = explain(
            "tun7",
            Stage::Attach,
            io::Error::from_raw_os_error(libc::EBUSY),
        );
        assert!(
            busy.to_string()
                .contains("tun7 is in use by another process"),
            "{busy}"
        );
        let other = explain(
            "tun7",
            Stage::Attach,
            io::Error::from_raw_os_error(libc::EIO),
        );
        assert!(matches!(other, TunError::Io { .. }), "{other}");
        assert!(
            other.to_string().starts_with("cannot open TUN tun7: "),
            "{other}"
        );
    }

    /// 0007 §8: the adapter applies the setup: addresses, the MTU when the device's is
    /// larger than the channel's, and routes; the server's own address stays off them.
    #[test]
    fn the_setup_becomes_ip_commands() {
        assert_eq!(
            commands("tun7", 1500, &setup(1400)),
            [
                "ip addr add 100.64.1.2/32 dev tun7",
                "ip addr add fd00:64::2/128 dev tun7",
                "ip link set dev tun7 mtu 1400",
                "ip route add 10.0.0.0/8 dev tun7",
                "ip route add fd00::/8 dev tun7",
            ]
        );
        let lines = commands("tun7", 1400, &setup(1400));
        assert!(!lines.iter().any(|l| l.contains("mtu")), "{lines:?}");
        let lines = commands("tun7", 1280, &setup(1400));
        assert!(
            !lines.iter().any(|l| l.contains("mtu")),
            "a smaller device MTU is fine"
        );
        let mut bare = setup(1400);
        bare.address6 = None;
        bare.routes.clear();
        assert_eq!(
            commands("tun7", 1400, &bare),
            ["ip addr add 100.64.1.2/32 dev tun7"]
        );
    }

    #[test]
    fn an_mtu_warning_names_the_fix() {
        assert_eq!(
            mtu_warning("tun7", 1500, 1400),
            Some(
                "TUN tun7 has MTU 1500 but the VPN carries 1400; packets above that are dropped: \
             run `sudo ip link set dev tun7 mtu 1400`"
                    .to_owned()
            )
        );
        assert_eq!(mtu_warning("tun7", 1400, 1400), None);
        assert_eq!(mtu_warning("tun7", 1280, 1400), None);
    }

    /// A device `tun7` of `mtu` over one end of a datagram socket pair, standing in for a TUN
    /// (with the offload header when `vnet`), and the other end, where the kernel would be.
    fn fake_tun(mtu: usize, vnet: bool) -> (UnixDatagram, Tun) {
        let (kernel, ours) = UnixDatagram::pair().unwrap();
        let ours = OwnedFd::from(ours);
        let tun = if vnet {
            Tun::from_vnet_fd("tun7", mtu, ours)
        } else {
            Tun::from_fd("tun7", mtu, ours)
        };
        (kernel, tun.unwrap())
    }

    /// The pump, on a datagram socket pair standing in for the TUN fd: packets read from
    /// the device reach the VPN, and packets from the VPN are written to it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn packets_are_pumped_both_ways() {
        let (kernel, tun) = fake_tun(1400, false);
        let (device, end) = packet_device(8);
        let _tasks = tun.pump(end).unwrap();
        // From the "kernel" into the VPN.
        kernel.send(&packet(1, 60)).unwrap();
        kernel.send(&packet(2, 1400)).unwrap();
        let first = tokio::time::timeout(
            Duration::from_secs(5),
            device.outgoing().lock().await.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(first, packet(1, 60));
        let second = device.outgoing().lock().await.recv().await.unwrap();
        assert_eq!(second, packet(2, 1400));
        // From the VPN to the "kernel".
        device.incoming().send(packet(3, 100)).await.unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 2048];
        let n = kernel.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], packet(3, 100).as_slice());
    }

    /// A frame as the kernel hands over a large TCP packet: a `virtio_net_hdr` and `payload`
    /// bytes of TCP data in IPv4 packets of one flow, `size` bytes to a segment.
    fn tso_frame(payload: usize, size: usize) -> Vec<u8> {
        use crate::vpn::gso::{
            F_NEEDS_CSUM, GSO_TCPV4, VnetHdr,
            tests::{ACK, frame, tcp4},
        };
        let hdr = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 40,
            gso_size: size as u16,
            csum_start: 20,
            csum_offset: 16,
        };
        frame(hdr, &tcp4(1000, ACK, &vec![7u8; payload]))
    }

    /// crs-obsp: a descriptor with the offload header hands the engine the segments of a
    /// large packet, one packet each, as the plain device would have carried them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_offloaded_tun_reads_a_large_packet_as_its_segments() {
        let (kernel, tun) = fake_tun(1400, true);
        assert!(tun.offloaded());
        let (device, end) = packet_device(8);
        let _tasks = tun.pump(end).unwrap();
        kernel.send(&tso_frame(1000 * 2 + 500, 1000)).unwrap();
        let mut lens = Vec::new();
        for _ in 0..3 {
            let p = tokio::time::timeout(
                Duration::from_secs(5),
                device.outgoing().lock().await.recv(),
            )
            .await
            .unwrap()
            .unwrap();
            lens.push(p.len());
        }
        assert_eq!(lens, [1040, 1040, 540]);
    }

    /// crs-obsp: the packets the stack has ready for one flow are written as one frame.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_offloaded_tun_writes_a_flows_segments_as_one_frame() {
        use crate::vpn::gso::{
            GSO_TCPV4, VNET_HDR_LEN, VnetHdr,
            tests::{ACK, data, tcp4},
        };
        let (kernel, tun) = fake_tun(1400, true);
        let (device, end) = packet_device(8);
        for i in 0..4u32 {
            device
                .incoming()
                .send(tcp4(1000 + i * 1000, ACK, &data(1000, i as u8)))
                .await
                .unwrap();
        }
        let _tasks = tun.pump(end).unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = vec![0u8; 70000];
        let n = kernel.recv(&mut buf).unwrap();
        let hdr = VnetHdr::parse(&buf[..n]).unwrap();
        assert_eq!(hdr.gso_type, GSO_TCPV4);
        assert_eq!(hdr.gso_size, 1000);
        assert_eq!(n, VNET_HDR_LEN + 40 + 4000);
    }

    /// crs-obsp: any other packet is written behind an empty header, which the device
    /// takes as a plain packet.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_offloaded_tun_writes_other_packets_behind_an_empty_header() {
        let (kernel, tun) = fake_tun(1400, true);
        let (device, end) = packet_device(8);
        let _tasks = tun.pump(end).unwrap();
        device.incoming().send(packet(3, 100)).await.unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 2048];
        let n = kernel.recv(&mut buf).unwrap();
        assert_eq!(buf[..10], [0; 10]);
        assert_eq!(&buf[10..n], packet(3, 100).as_slice());
    }

    /// crs-obsp: a real device attached with the offload header says so, and a descriptor
    /// passed down with it is recognised. Needs `CHISEL_TEST_TUN`; skips without it.
    #[tokio::test]
    async fn a_real_tun_can_be_opened_offloaded() {
        let Some((name, _only)) = real_tun().await else {
            return;
        };
        let tun = Tun::open_offloaded(&name).unwrap();
        assert!(tun.offloaded(), "the kernel refused IFF_VNET_HDR");
        let inherited = Tun::from_inherited_fd(tun.fd.as_raw_fd()).unwrap();
        assert!(inherited.offloaded());
        assert_eq!(inherited.name(), name);
        // crs-6jii: the TUN helper's descriptor reaches `from_fd`, which asks the kernel for
        // the frame mode rather than assume plain packets.
        let handed = Tun::from_fd(&name, 1400, tun.fd.try_clone().unwrap()).unwrap();
        assert!(handed.offloaded(), "from_fd read offloaded frames as plain");
        // A descriptor of another interface than the one asked for is refused.
        let other = Tun::from_fd("chisel-other0", 1400, tun.fd.try_clone().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            other.contains(&name) && other.contains("chisel-other0"),
            "{other}"
        );
    }

    /// crs-6jii review: a descriptor handed over (`from_fd`) is held to what
    /// `from_inherited_fd` asks of one: a TUN, without packet information, of the interface
    /// asked for. A TAP or a packet-information TUN would have every frame misread.
    #[test]
    fn a_handed_over_tun_is_checked_like_an_inherited_one() {
        let (tun, no_pi, vnet) = (libc::IFF_TUN as i16, libc::IFF_NO_PI as i16, IFF_VNET_HDR);
        let tap = libc::IFF_TAP as i16;
        assert_eq!(check_tun(tun | no_pi, "tun7", Some("tun7")), Ok(false));
        assert_eq!(
            check_tun(tun | no_pi | vnet, "tun7", Some("tun7")),
            Ok(true)
        );
        assert_eq!(check_tun(tun | no_pi, "tun7", None), Ok(false));
        for (flags, kernel, want, why) in [
            (tap | no_pi, "tun7", Some("tun7"), "not a TUN"),
            (tun, "tun7", Some("tun7"), "packet information"),
            (tun | no_pi, "tun8", Some("tun7"), "tun8"),
        ] {
            let error = check_tun(flags, kernel, want).unwrap_err();
            assert!(error.contains(why), "{flags:#x} {kernel}: {error}");
        }
    }

    /// crs-obsp: the packet device says the TUN's MTU, so the stack's TCP follows the link.
    #[tokio::test]
    async fn the_device_carries_the_tuns_mtu() {
        let (_kernel, tun) = fake_tun(9000, false);
        let (device, _tasks) = tun.into_device(8).unwrap();
        assert_eq!(device.mtu(), 9000);
    }

    /// `TunTasks` is part of the published API: it stays `UnwindSafe` and `RefUnwindSafe`
    /// (cargo-semver-checks: `auto_trait_impl_removed`), whatever it holds.
    #[test]
    fn the_tasks_keep_their_unwind_safety() {
        fn needs<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        needs::<TunTasks>();
    }

    /// crs-s0w7: dropping the tasks gives the descriptor up at once. A reopen of the real
    /// device answered busy until the aborted tasks next ran, so the socket pair's far end
    /// must see its peer gone with no yield to the runtime in between (this test's runtime
    /// runs one thread, so an abort cannot take effect before the first `await`).
    #[tokio::test]
    async fn dropping_the_tasks_releases_the_descriptor_at_once() {
        let (kernel, tun) = fake_tun(1400, false);
        let (_device, end) = packet_device(8);
        let tasks = tun.pump(end).unwrap();
        assert!(kernel.send(&packet(1, 60)).is_ok(), "the peer is there");
        drop(tasks);
        assert!(
            kernel.send(&packet(2, 60)).is_err(),
            "the descriptor is still held after the drop"
        );
    }

    /// crs-rqvn (a hang of the `tun` CI job): a read of 0 bytes ends the reader. Dropping the
    /// tasks points the descriptor at `/dev/null`, which reads 0 at once and never blocks, so
    /// a reader still awake then read on forever without yielding: its abort never took effect,
    /// and the runtime's shutdown waited for it. The runtime is shut down in the background
    /// here, so a reader that spins fails the test instead of hanging it.
    #[test]
    fn a_reader_that_reads_end_of_file_stops() {
        let rt = two_workers();
        let ended = rt.block_on(async {
            let (kernel, ours) = std::os::unix::net::UnixStream::pair().unwrap();
            let tun = Tun::from_fd("tun7", 1400, OwnedFd::from(ours)).unwrap();
            let (device, end) = packet_device(8);
            let _tasks = tun.pump(end).unwrap();
            drop(kernel);
            let mut outgoing = device.outgoing().lock().await;
            tokio::time::timeout(Duration::from_secs(5), outgoing.recv()).await
        });
        rt.shutdown_background();
        assert!(matches!(ended, Ok(None)), "the reader ended: {ended:?}");
    }

    /// A runtime of two workers that a test can shut down in the background, so a task that
    /// never yields fails the test instead of hanging it.
    fn two_workers() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    /// crs-siln: the release must not race a call still in the kernel on the old descriptor.
    /// `dup2` over the number while a read or write is in flight leaves that call holding the
    /// device, so a reopen right after the drop answered busy (about once in 45 runs). Here a
    /// call is held in flight: the drop must wait for it, and then release the device at once.
    #[test]
    fn the_release_waits_for_a_call_in_flight_on_the_device() {
        use std::io::Read;
        use std::sync::mpsc;
        let rt = two_workers();
        let (mut kernel, ours) = std::os::unix::net::UnixStream::pair().unwrap();
        let tun = Tun::from_fd("tun7", 1400, OwnedFd::from(ours)).unwrap();
        let (_device, end) = packet_device(8);
        let tasks = rt.block_on(async { tun.pump(end) }).unwrap();
        let device = Arc::clone(&tasks.held);
        let (entered, in_call) = mpsc::channel();
        let (finish, go) = mpsc::channel::<()>();
        // The held call borrows it from a task on another thread.
        let go = std::sync::Mutex::new(go);
        let call = rt.spawn(async move {
            device
                .ready(Interest::WRITABLE, |_| {
                    entered.send(()).unwrap();
                    let _ = go.lock().unwrap().recv_timeout(Duration::from_secs(5));
                    Ok(())
                })
                .await
        });
        in_call
            .recv_timeout(Duration::from_secs(5))
            .expect("the call started");
        let released = std::thread::spawn(move || drop(tasks));
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !released.is_finished(),
            "the device was released under a call in flight"
        );
        finish.send(()).unwrap();
        released.join().unwrap();
        let done = rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), call).await });
        assert!(matches!(done, Ok(Ok(Ok(())))), "{done:?}");
        kernel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(
            kernel.read(&mut [0u8; 1]).unwrap(),
            0,
            "the device is released once the call is done"
        );
        rt.shutdown_background();
    }

    /// crs-siln review: the release waits for calls in flight, so no call may block in the
    /// kernel. The device makes its descriptor non-blocking itself, whoever handed it over.
    #[test]
    fn a_registered_device_never_blocks_a_call() {
        let rt = two_workers();
        let (_kernel, ours) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(false).unwrap();
        let device = rt
            .block_on(async { Device::register(OwnedFd::from(ours)) })
            .unwrap();
        // SAFETY: a plain fcntl on a descriptor the device keeps open.
        let flags = unsafe { libc::fcntl(device.fd.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags & libc::O_NONBLOCK, 0, "flags {flags:#x}");
        rt.shutdown_background();
    }

    /// crs-siln review: a reader parked waiting for a packet holds no call in flight (it waits
    /// for readiness, outside the lock), so the drop releases the device at once.
    #[test]
    fn a_release_with_the_reader_parked_completes_at_once() {
        use std::io::Read;
        let rt = two_workers();
        let (mut kernel, ours) = std::os::unix::net::UnixStream::pair().unwrap();
        let tun = Tun::from_fd("tun7", 1400, OwnedFd::from(ours)).unwrap();
        let (_device, end) = packet_device(8);
        let tasks = rt.block_on(async { tun.pump(end) }).unwrap();
        // Long enough for the reader to find nothing and park.
        std::thread::sleep(Duration::from_millis(100));
        let released = std::thread::spawn(move || drop(tasks));
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !released.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(released.is_finished(), "the drop waited on a parked reader");
        released.join().unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(
            kernel.read(&mut [0u8; 1]).unwrap(),
            0,
            "the device is released"
        );
        rt.shutdown_background();
    }

    /// The real device's name and the right to attach it, or `None` (the test skips) without
    /// `CHISEL_TEST_TUN`.
    async fn real_tun() -> Option<(String, tokio::sync::MutexGuard<'static, ()>)> {
        let Ok(name) = std::env::var("CHISEL_TEST_TUN") else {
            eprintln!(
                "skipped: CHISEL_TEST_TUN is not set (an admin creates the device: \
                 sudo ip tuntap add dev NAME mode tun user $USER; \
                 sudo ip addr add 10.77.0.1/24 dev NAME; sudo ip link set NAME up)"
            );
            return None;
        };
        Some((name, REAL_TUN.lock().await))
    }

    /// crs-s0w7: the real device can be opened again right after its pump is dropped, with no
    /// retry. Needs `CHISEL_TEST_TUN`, as the tests below; skips without it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_tun_reopens_right_after_its_pump_is_dropped() {
        let Some((name, _only)) = real_tun().await else {
            return;
        };
        let first = Tun::open(&name).unwrap();
        let (_device, end) = packet_device(16);
        let tasks = first.pump(end).unwrap();
        drop(tasks);
        Tun::open(&name).expect("the device is free again at once");
    }

    #[test]
    fn a_missing_device_is_explained_not_created() {
        // Run as root, opening would create the device (the kernel allows it).
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: running as root, where a TUN can be created");
            return;
        }
        let err = Tun::open("chisel-none0").unwrap_err();
        assert!(
            matches!(
                err,
                TunError::PermissionDenied { .. } | TunError::NoTunModule(_)
            ),
            "{err}"
        );
        assert!(err.to_string().contains("sudo"), "{err}");
    }

    /// The real device can be attached once at a time (`TUNSETIFF` answers busy to a second
    /// open), and tests run in parallel: the tests that open it hold this.
    static REAL_TUN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A real device, as a launcher would pass it down (`--vpn-tun-fd`): its name and MTU
    /// come from the kernel. Needs `CHISEL_TEST_TUN`, as the test below; skips without it.
    #[tokio::test]
    async fn an_inherited_fd_of_a_real_tun_is_the_device() {
        let Some((name, _only)) = real_tun().await else {
            return;
        };
        let opened = Tun::open(&name).unwrap();
        let inherited = Tun::from_inherited_fd(opened.fd.as_raw_fd()).unwrap();
        assert_eq!(
            (inherited.name(), inherited.mtu()),
            (name.as_str(), opened.mtu())
        );
    }

    /// A real device, made by the admin step of the `tun` CI job: set `CHISEL_TEST_TUN` to
    /// its name, with `10.77.0.1/24` on it and up. Without it the test skips.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_tun_carries_packets_both_ways() {
        let Some((name, _only)) = real_tun().await else {
            return;
        };
        let tun = Tun::open(&name).unwrap();
        assert!(tun.mtu() >= 576, "{}", tun.mtu());
        let (device, end) = packet_device(16);
        let _tasks = tun.pump(end).unwrap();
        // The kernel sends a datagram to an address on the device's subnet: it arrives. A device
        // that has only just been attached may not carry traffic yet (its route can still be
        // marked link-down), so the datagram is sent again until one comes through.
        let sock = std::net::UdpSocket::bind("10.77.0.1:0").unwrap();
        // The kernel also sends IPv6 router solicitations and the like on a new interface:
        // skip to the datagram's packet.
        let got = tokio::time::timeout(Duration::from_secs(15), async {
            let mut resend = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = resend.tick() => {
                        let _ = sock.send_to(b"ping", "10.77.0.2:9");
                    }
                    packet = async { device.outgoing().lock().await.recv().await } => {
                        let packet = packet.unwrap();
                        if packet.len() >= 20 && packet[0] >> 4 == 4 && packet[16..20] == [10, 77, 0, 2] {
                            break packet;
                        }
                    }
                }
            }
        })
        .await
        .expect("an IPv4 packet to the peer address, with no packet-info header");
        assert_eq!(&got[16..20], &[10, 77, 0, 2], "to the peer address");
        // A packet we write is delivered to the socket that is bound for it.
        let port = sock.local_addr().unwrap().port();
        let reply = ipv4_udp([10, 77, 0, 2], [10, 77, 0, 1], 9, port, b"pong");
        device.incoming().send(reply).await.unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = sock.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from.port()), (&b"pong"[..], 9));
    }

    /// The kernel drops a packet whose IPv4 header checksum is wrong, so the real-device
    /// test's packet must have the right one: the header's words, checksum included, sum to
    /// 0xffff in ones' complement.
    #[test]
    fn the_test_packet_has_a_valid_ipv4_header_checksum() {
        let p = ipv4_udp([10, 77, 0, 2], [10, 77, 0, 1], 9, 4000, b"pong");
        assert_eq!(ones_complement_sum(&p[..20]), 0xffff, "{p:02x?}");
    }

    /// The ones' complement sum of `bytes` as 16-bit big-endian words.
    fn ones_complement_sum(bytes: &[u8]) -> u16 {
        let sum: u32 = bytes
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        let folded = (sum & 0xffff) + (sum >> 16);
        u16::try_from((folded & 0xffff) + (folded >> 16)).expect("folded to 16 bits")
    }

    /// An IPv4/UDP packet with a valid header checksum and no UDP checksum.
    fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + data.len();
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        let sum = !ones_complement_sum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&u16::try_from(8 + data.len()).unwrap().to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(data);
        p
    }
}
