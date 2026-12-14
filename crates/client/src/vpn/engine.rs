//! The packet-device engine (decision 0007 §1, §5, §6), behind the `vpn` feature: a
//! userspace TCP/IP stack (smoltcp) terminates each TCP connection a packet device carries,
//! and the engine opens a `vpn-tcp@D` flow for it; each UDP (source, destination) pair is a
//! `vpn-udp@D` flow. Everything else (ICMP) still crosses the packet channel.
//!
//! - **TCP** (§5): a SYN is held until its flow opens. Then a socket listening on the
//!   destination takes it and completes the handshake. A flow that does not open is answered
//!   as a network would: RST for a refused or failed connect, ICMP "network unreachable"
//!   outside the routes, "administratively prohibited" for the server's policy. Each flow's
//!   bytes are taken from the channel only as its socket has room, so a slow app backs up its
//!   own flow's SSH window and nothing else.
//! - **UDP:** datagrams queue for their flow and are dropped when it is full, never waiting
//!   (§5); a flow closes after `CHISEL_UDP_DEADLINE` without a datagram either way, and at most
//!   `CHISEL_UDP_MAX_CONNS` are open.
//! - **MTU** (§6): the stack's segments are bounded by the device's MTU. A packet for the
//!   packet channel over its MTU is answered "fragmentation needed" / "packet too big".

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use chisel_core::vpn::icmp::checksum;
use chisel_core::vpn::{Datagram, DatagramReader, encode_datagram};
use chisel_tunnel::quic_flows::Lane;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr,
    Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

use super::{Counts, PacketDevice, Vpn, VpnStream, carry};
use crate::log::debug;

/// The device MTU when the config names none (§6).
const DEVICE_MTU: usize = 1500;
/// The least a stack MTU can be (RFC 791's smallest datagram every host takes), and the most an IP
/// packet can hold.
const MIN_STACK_MTU: usize = 576;
const MAX_IP_PACKET: usize = 65535;

/// The MTU the stack's TCP uses: the device's own when it says (`device`, kept to what an IP
/// packet can be and above a minimal one), else the configured one, else the default (§6).
fn stack_mtu(configured: usize, device: usize) -> usize {
    match (device, configured) {
        (0, 0) => DEVICE_MTU,
        (0, configured) => configured,
        (device, _) => device.clamp(MIN_STACK_MTU, MAX_IP_PACKET),
    }
}

/// Each TCP socket's buffers, each way.
const TCP_BUFFER: usize = 64 * 1024;
/// How much a flow's reader takes from its channel at a time.
const READ_CHUNK: usize = 16 * 1024;
/// Chunks waiting for a flow's channel: what its socket hands over before its window closes.
const WRITE_QUEUE: usize = 4;
/// The most egress rounds one turn of the engine runs, each sending up to one segment per
/// socket: a socket buffer's worth of 1460-byte segments, and a bound so that a turn always ends.
const EGRESS_ROUNDS: usize = 64;
/// Datagrams waiting for a UDP flow, and packets waiting for the packet channel.
const QUEUE: usize = 64;
/// The stack's own addresses, which no packet uses: with them as the routes' gateway,
/// smoltcp's "any IP" mode accepts packets to every destination (RFC 7600's dummy IPv4
/// address, and RFC 6666's discard prefix).
const STACK_V4: [u8; 4] = [192, 0, 0, 8];
const STACK_V6: [u16; 8] = [0x100, 0, 0, 0, 0, 0, 0, 1];

/// A TCP or UDP flow: the app's address and where it goes.
type Key = (SocketAddr, SocketAddr);

/// Serve one packet channel over `device` with the stack in front, until the channel ends.
pub(crate) async fn run<S>(
    stream: S,
    mtu: usize,
    device: &PacketDevice,
    vpn: Arc<Vpn>,
    lanes: &mut mpsc::Receiver<Lane>,
) -> Counts
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (to_channel, mut for_channel) = mpsc::channel(QUEUE);
    let mut from_device = device.outgoing().lock().await;
    let mut engine = Engine::new(&vpn, device, mtu, to_channel);
    tokio::select! {
        counts = carry(stream, mtu, &mut for_channel, device, lanes, &vpn.log) => counts,
        () = engine.run(&mut from_device) => Counts::default(),
    }
}

/// What the flows' tasks tell the engine.
enum Event {
    /// A held SYN's flow opened, or did not.
    Opened(Key, Vec<u8>, Box<io::Result<VpnStream>>),
    /// Bytes from a TCP flow's channel; `taken` once its socket has them.
    Data(Key, Vec<u8>, oneshot::Sender<()>),
    /// A TCP flow's channel ended: EOF, or an error.
    Ended(Key, bool),
    /// A UDP flow closed.
    UdpClosed(Key),
}

/// A TCP connection the stack terminates, and its flow.
struct TcpFlow {
    socket: SocketHandle,
    /// Bytes for the flow's channel; dropped once the app closes its side.
    to_flow: Option<mpsc::Sender<Vec<u8>>>,
    /// Bytes from the channel not yet in the socket, how many are, and who waits for them.
    from_flow: Option<(Vec<u8>, usize, oneshot::Sender<()>)>,
    /// The channel sent EOF: close the socket once `from_flow` is in it.
    eof: bool,
    _tasks: Tasks,
}

/// Tasks aborted with their flow.
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

struct Engine<'a> {
    vpn: &'a Arc<Vpn>,
    device: &'a PacketDevice,
    /// The packet channel's MTU.
    mtu: usize,
    to_channel: mpsc::Sender<Vec<u8>>,
    phy: Phy,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: HashMap<Key, TcpFlow>,
    /// SYNs whose flows are opening: a retransmission waits for them.
    opening: HashSet<Key>,
    udp: HashMap<Key, (mpsc::Sender<Vec<u8>>, Tasks)>,
    udp_limits: chisel_tunnel::udp::Limits,
    events: mpsc::UnboundedSender<Event>,
    events_rx: mpsc::UnboundedReceiver<Event>,
    /// A flow's channel took bytes: its socket may have more.
    wake: Arc<Notify>,
}

impl<'a> Engine<'a> {
    fn new(
        vpn: &'a Arc<Vpn>,
        device: &'a PacketDevice,
        mtu: usize,
        to_channel: mpsc::Sender<Vec<u8>>,
    ) -> Engine<'a> {
        let device_mtu = stack_mtu(vpn.mtu, device.mtu());
        let mut phy = Phy {
            rx: VecDeque::new(),
            tx: device.incoming().clone(),
            mtu: device_mtu,
        };
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut phy, Instant::now());
        let (v4, v6) = (STACK_V4.into(), STACK_V6.into());
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 32)).ok();
            addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 128)).ok();
        });
        iface.routes_mut().add_default_ipv4_route(v4).ok();
        iface.routes_mut().add_default_ipv6_route(v6).ok();
        iface.set_any_ip(true);
        let (events, events_rx) = mpsc::unbounded_channel();
        let get = |name: &str| std::env::var(name).ok();
        let mut udp_limits = chisel_tunnel::socks_udp::limits_from_env(&get);
        if let Some(deadline) = vpn.udp_deadline {
            udp_limits.deadline = deadline;
        }
        Engine {
            vpn,
            device,
            mtu,
            to_channel,
            phy,
            iface,
            sockets: SocketSet::new(Vec::new()),
            tcp: HashMap::new(),
            opening: HashSet::new(),
            udp: HashMap::new(),
            udp_limits,
            events,
            events_rx,
            wake: Arc::new(Notify::new()),
        }
    }

    /// Run until the device's queue closes.
    async fn run(&mut self, from_device: &mut mpsc::Receiver<Vec<u8>>) {
        loop {
            self.poll();
            let delay = self
                .iface
                .poll_delay(Instant::now(), &self.sockets)
                .map_or(Duration::from_secs(1), Duration::from);
            let full = self.phy.is_full();
            let device = self.phy.tx.clone();
            tokio::select! {
                // The stack has packets the device has no room for yet.
                Ok(room) = device.reserve(), if full => drop(room),
                packet = from_device.recv() => match packet {
                    Some(packet) => self.packet(packet),
                    None => return,
                },
                Some(event) = self.events_rx.recv() => self.event(event),
                () = self.wake.notified() => {}
                // Not while full: the stack's pending packets would make that a busy loop.
                () = tokio::time::sleep(delay), if !full => {}
            }
        }
    }

    /// Let the stack take its packets, move each flow's bytes, and send the stack's packets.
    fn poll(&mut self) {
        self.iface
            .poll(Instant::now(), &mut self.phy, &mut self.sockets);
        self.service();
        self.send();
    }

    /// Send what the sockets have and the app's windows allow, while the device has room.
    /// `Interface::poll` sends at most one segment per socket (crs-hpvf), so this runs
    /// egress round after round until a round sends nothing.
    fn send(&mut self) {
        for _ in 0..EGRESS_ROUNDS {
            if self.phy.is_full()
                || self
                    .iface
                    .poll_egress(Instant::now(), &mut self.phy, &mut self.sockets)
                    == PollResult::None
            {
                break;
            }
        }
    }

    /// A packet from the device.
    fn packet(&mut self, packet: Vec<u8>) {
        let Some(ip) = Ip::parse(&packet) else {
            return;
        };
        match ip.protocol {
            IpProtocol::Tcp => self.tcp_packet(&ip, packet),
            IpProtocol::Udp => self.udp_packet(&ip, &packet),
            _ if packet.len() > self.mtu => {
                // The server never fragments (§6).
                let too_big = icmp_error(&packet, &ip, Unreachable::TooBig(self.mtu));
                self.to_device(too_big);
            }
            _ => {
                // Never wait for the channel: a full queue drops (§5).
                let _ = self.to_channel.try_send(packet);
            }
        }
    }

    fn tcp_packet(&mut self, ip: &Ip, packet: Vec<u8>) {
        let Ok(segment) = TcpPacket::new_checked(ip.payload(&packet)) else {
            return;
        };
        let key = (
            SocketAddr::new(ip.src, segment.src_port()),
            SocketAddr::new(ip.dst, segment.dst_port()),
        );
        let opens = segment.syn() && !segment.ack();
        if !opens || self.tcp.contains_key(&key) {
            self.phy.rx.push_back(packet);
        } else if self.opening.insert(key) {
            let (vpn, events) = (self.vpn.clone(), self.events.clone());
            tokio::spawn(async move {
                let opened = vpn.connect(key.1).await;
                let _ = events.send(Event::Opened(key, packet, Box::new(opened)));
            });
        }
    }

    fn udp_packet(&mut self, ip: &Ip, packet: &[u8]) {
        let Ok(datagram) = UdpPacket::new_checked(ip.payload(packet)) else {
            return;
        };
        let key = (
            SocketAddr::new(ip.src, datagram.src_port()),
            SocketAddr::new(ip.dst, datagram.dst_port()),
        );
        let payload = datagram.payload().to_vec();
        if let Some((queue, _)) = self.udp.get(&key) {
            let _ = queue.try_send(payload);
            return;
        }
        if self.udp.len() >= self.udp_limits.max_conns {
            return;
        }
        let (queue, datagrams) = mpsc::channel(QUEUE);
        let _ = queue.try_send(payload);
        let task = tokio::spawn(udp_flow(
            key,
            packet.to_vec(),
            datagrams,
            self.vpn.clone(),
            self.device.incoming().clone(),
            self.udp_limits,
            self.events.clone(),
        ));
        self.udp.insert(key, (queue, Tasks(vec![task])));
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::Opened(key, syn, opened) => {
                self.opening.remove(&key);
                match *opened {
                    Ok(flow) => self.opened(key, syn, flow),
                    Err(e) => {
                        debug!(self.vpn.log, "VPN: tcp flow to {}: {e}", key.1);
                        if let Some(answer) = refusal(&syn, &e) {
                            self.to_device(answer);
                        }
                    }
                }
            }
            Event::Data(key, bytes, taken) => match self.tcp.get_mut(&key) {
                Some(flow) => flow.from_flow = Some((bytes, 0, taken)),
                None => drop(taken),
            },
            Event::Ended(key, failed) => {
                if let Some(flow) = self.tcp.get_mut(&key) {
                    if failed {
                        self.sockets.get_mut::<tcp::Socket>(flow.socket).abort();
                    } else {
                        flow.eof = true;
                    }
                }
            }
            Event::UdpClosed(key) => {
                self.udp.remove(&key);
            }
        }
    }

    /// A held SYN's flow is open: a socket listening on its destination takes it.
    fn opened(&mut self, key: Key, syn: Vec<u8>, flow: VpnStream) {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        let local = IpListenEndpoint {
            addr: Some(key.1.ip().into()),
            port: key.1.port(),
        };
        if socket.listen(local).is_err() {
            return;
        }
        let socket = self.sockets.add(socket);
        let (mut reader, mut writer) = tokio::io::split(flow);
        let events = self.events.clone();
        let read = tokio::spawn(async move {
            let mut buf = vec![0; READ_CHUNK];
            let failed = loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break false,
                    Ok(n) => {
                        let (taken, wait) = oneshot::channel();
                        if events
                            .send(Event::Data(key, buf[..n].to_vec(), taken))
                            .is_err()
                            || wait.await.is_err()
                        {
                            return;
                        }
                    }
                    Err(_) => break true,
                }
            };
            let _ = events.send(Event::Ended(key, failed));
        });
        let (to_flow, mut chunks) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE);
        let wake = self.wake.clone();
        let write = tokio::spawn(async move {
            while let Some(chunk) = chunks.recv().await {
                if writer.write_all(&chunk).await.is_err() {
                    return;
                }
                wake.notify_one();
            }
            let _ = writer.shutdown().await;
        });
        self.tcp.insert(
            key,
            TcpFlow {
                socket,
                to_flow: Some(to_flow),
                from_flow: None,
                eof: false,
                _tasks: Tasks(vec![read, write]),
            },
        );
        self.phy.rx.push_back(syn);
    }

    /// Move each TCP flow's bytes between its socket and its channel; forget closed ones.
    fn service(&mut self) {
        let mut closed = Vec::new();
        for (key, flow) in &mut self.tcp {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.socket);
            if let Some((bytes, sent, _)) = &mut flow.from_flow {
                if socket.can_send() {
                    *sent += socket.send_slice(&bytes[*sent..]).unwrap_or(0);
                }
                if *sent == bytes.len()
                    && let Some((_, _, taken)) = flow.from_flow.take()
                {
                    let _ = taken.send(());
                }
            }
            if flow.eof && flow.from_flow.is_none() {
                socket.close();
            }
            while socket.can_recv() {
                let Some(to_flow) = &flow.to_flow else { break };
                let Ok(permit) = to_flow.try_reserve() else {
                    break;
                };
                if let Ok(chunk) = socket.recv(|data| (data.len(), data.to_vec())) {
                    permit.send(chunk);
                }
            }
            // The app closed its side (a socket still handshaking has not): the channel gets
            // EOF once what the app sent is out.
            let state = socket.state();
            let app_closed = matches!(
                state,
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            );
            if app_closed && socket.recv_queue() == 0 {
                flow.to_flow = None;
            }
            if matches!(state, tcp::State::Closed | tcp::State::TimeWait) {
                closed.push(*key);
            }
        }
        for key in closed {
            if let Some(flow) = self.tcp.remove(&key) {
                self.sockets.remove(flow.socket);
            }
        }
    }

    /// A packet the engine makes, for the device; dropped when its queue is full (§5).
    fn to_device(&self, packet: Vec<u8>) {
        let _ = self.device.incoming().try_send(packet);
    }
}

/// One UDP flow: its datagrams to the flow's channel, the replies back to the device as
/// packets from the destination, until it is idle for the deadline.
async fn udp_flow(
    key: Key,
    first: Vec<u8>,
    mut datagrams: mpsc::Receiver<Vec<u8>>,
    vpn: Arc<Vpn>,
    device: mpsc::Sender<Vec<u8>>,
    limits: chisel_tunnel::udp::Limits,
    events: mpsc::UnboundedSender<Event>,
) {
    let flow = match vpn.udp(key.1).await {
        Ok(flow) => flow,
        Err(e) => {
            debug!(vpn.log, "VPN: udp flow to {}: {e}", key.1);
            if let Some(answer) = refusal(&first, &e) {
                let _ = device.try_send(answer);
            }
            let _ = events.send(Event::UdpClosed(key));
            return;
        }
    };
    let (mut reader, mut writer) = tokio::io::split(flow);
    let mut replies = DatagramReader::new(limits.max_size);
    let mut buf = vec![0; 64 * 1024];
    let mut frame = Vec::new();
    loop {
        tokio::select! {
            datagram = datagrams.recv() => {
                let Some(datagram) = datagram else { break };
                frame.clear();
                encode_datagram(&datagram, &mut frame);
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
            read = reader.read(&mut buf) => match read {
                Ok(n @ 1..) => {
                    replies.push(&buf[..n]);
                    while let Some(reply) = replies.next_datagram() {
                        if let Datagram::Data(payload) = reply {
                            let _ = device.try_send(udp_packet(key.1, key.0, &payload));
                        }
                    }
                }
                _ => break,
            },
            () = tokio::time::sleep(limits.deadline) => break,
        }
    }
    let _ = events.send(Event::UdpClosed(key));
}

/// The header fields of a device packet the engine reads.
struct Ip {
    src: IpAddr,
    dst: IpAddr,
    protocol: IpProtocol,
    header_len: usize,
    total_len: usize,
}

impl Ip {
    fn parse(packet: &[u8]) -> Option<Ip> {
        match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                Some(Ip {
                    src: IpAddr::V4(ip.src_addr()),
                    dst: IpAddr::V4(ip.dst_addr()),
                    protocol: ip.next_header(),
                    header_len: usize::from(ip.header_len()),
                    total_len: usize::from(ip.total_len()),
                })
            }
            6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                Some(Ip {
                    src: IpAddr::V6(ip.src_addr()),
                    dst: IpAddr::V6(ip.dst_addr()),
                    protocol: ip.next_header(),
                    header_len: 40,
                    total_len: 40 + usize::from(ip.payload_len()),
                })
            }
            _ => None,
        }
    }

    fn payload<'p>(&self, packet: &'p [u8]) -> &'p [u8] {
        &packet[self.header_len..self.total_len.min(packet.len())]
    }
}

/// How the device hears that a flow did not open (§5): `None` when nothing is sent.
fn refusal(packet: &[u8], e: &io::Error) -> Option<Vec<u8>> {
    let ip = Ip::parse(packet)?;
    match e.kind() {
        io::ErrorKind::NetworkUnreachable => Some(icmp_error(packet, &ip, Unreachable::Network)),
        io::ErrorKind::PermissionDenied => Some(icmp_error(packet, &ip, Unreachable::Prohibited)),
        _ if ip.protocol == IpProtocol::Tcp => reset(packet, &ip),
        _ => Some(icmp_error(packet, &ip, Unreachable::Port)),
    }
}

/// The RST that answers `syn`, from where it was going.
fn reset(syn: &[u8], ip: &Ip) -> Option<Vec<u8>> {
    let segment = TcpPacket::new_checked(ip.payload(syn)).ok()?;
    let repr = TcpRepr {
        src_port: segment.dst_port(),
        dst_port: segment.src_port(),
        control: TcpControl::Rst,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(segment.seq_number() + 1),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let mut body = vec![0; repr.buffer_len()];
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut body),
        &ip.dst.into(),
        &ip.src.into(),
        &ChecksumCapabilities::default(),
    );
    Some(ip_packet(ip.dst, ip.src, IpProtocol::Tcp, &body))
}

/// A UDP datagram from `src` to `dst`, as an IP packet.
fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let repr = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    let mut body = vec![0; 8 + payload.len()];
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut body),
        &src.ip().into(),
        &dst.ip().into(),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    ip_packet(src.ip(), dst.ip(), IpProtocol::Udp, &body)
}

/// An IP packet from `src` to `dst` carrying `body`; both addresses of one family.
fn ip_packet(src: IpAddr, dst: IpAddr, protocol: IpProtocol, body: &[u8]) -> Vec<u8> {
    let mut packet;
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let repr = Ipv4Repr {
                src_addr: src,
                dst_addr: dst,
                next_header: protocol,
                payload_len: body.len(),
                hop_limit: 64,
            };
            packet = vec![0; repr.buffer_len() + body.len()];
            let mut ip = Ipv4Packet::new_unchecked(&mut packet);
            repr.emit(&mut ip, &ChecksumCapabilities::default());
            ip.payload_mut().copy_from_slice(body);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let repr = Ipv6Repr {
                src_addr: src,
                dst_addr: dst,
                next_header: protocol,
                payload_len: body.len(),
                hop_limit: 64,
            };
            packet = vec![0; repr.buffer_len() + body.len()];
            let mut ip = Ipv6Packet::new_unchecked(&mut packet);
            repr.emit(&mut ip);
            ip.payload_mut().copy_from_slice(body);
        }
        _ => unreachable!("a packet's addresses are of one family"),
    }
    packet
}

/// Why an ICMP error says a packet went no further.
#[derive(Debug, Clone, Copy)]
enum Unreachable {
    Network,
    Port,
    Prohibited,
    /// Over the next hop's MTU, which it names.
    TooBig(usize),
}

/// The ICMP or ICMPv6 error that answers `packet`, from where it was going, quoting as much
/// of it as fits a minimum-MTU packet.
fn icmp_error(packet: &[u8], ip: &Ip, why: Unreachable) -> Vec<u8> {
    let mtu = |m: usize| u32::try_from(m).unwrap_or(u32::MAX);
    match (ip.src, ip.dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let (code, rest) = match why {
                Unreachable::Network => (0, 0),
                Unreachable::Port => (3, 0),
                Unreachable::Prohibited => (13, 0),
                Unreachable::TooBig(m) => (4, mtu(m).min(0xffff)),
            };
            // RFC 1812 §4.3.2.3: as much as fits 576 bytes.
            let quoted = &packet[..packet.len().min(576 - 28)];
            let mut message = vec![3, code, 0, 0];
            message.extend_from_slice(&rest.to_be_bytes());
            message.extend_from_slice(quoted);
            let sum = checksum(&[&message]);
            message[2..4].copy_from_slice(&sum.to_be_bytes());
            ip_packet(ip.dst, ip.src, IpProtocol::Icmp, &message)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let (kind, code, rest) = match why {
                Unreachable::Network => (1, 0, 0),
                Unreachable::Port => (1, 4, 0),
                Unreachable::Prohibited => (1, 1, 0),
                Unreachable::TooBig(m) => (2, 0, mtu(m)),
            };
            // RFC 4443 §2.4: as much as fits the minimum MTU, 1280 bytes.
            let quoted = &packet[..packet.len().min(1280 - 48)];
            let mut message = vec![kind, code, 0, 0];
            message.extend_from_slice(&rest.to_be_bytes());
            message.extend_from_slice(quoted);
            let len = u32::try_from(message.len()).expect("quoted to fit");
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&len.to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            let sum = checksum(&[&pseudo, &message]);
            message[2..4].copy_from_slice(&sum.to_be_bytes());
            ip_packet(ip.dst, ip.src, IpProtocol::Icmpv6, &message)
        }
        _ => unreachable!("a packet's addresses are of one family"),
    }
}

/// The stack's side of the device: packets the engine hands it, and its own packets
/// straight to the device's queue (dropped when it is full, §5).
struct Phy {
    rx: VecDeque<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    mtu: usize,
}

impl Phy {
    /// The device's queue has no room: the stack keeps its packets until it has (the engine
    /// waits for room, see [`Engine::run`]) rather than have them dropped and sent again.
    fn is_full(&self) -> bool {
        self.tx.capacity() == 0
    }

    /// A token for one packet to the device, or none while its queue is full.
    fn token(&self) -> Option<TxToken<'_>> {
        (!self.is_full()).then_some(TxToken(&self.tx))
    }
}

impl phy::Device for Phy {
    type RxToken<'t> = RxToken;
    type TxToken<'t> = TxToken<'t>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken, TxToken<'_>)> {
        if self.is_full() {
            return None;
        }
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&self.tx)))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        self.token()
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct RxToken(Vec<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct TxToken<'t>(&'t mpsc::Sender<Vec<u8>>);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        let _ = self.0.try_send(packet);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::{Device, TxToken as _};

    /// A queue to the device that is full holds the stack's packets back; they are not
    /// dropped, so the stack keeps them and sends them once the device has taken some.
    #[test]
    fn a_full_device_queue_holds_the_stack_back() {
        let (tx, mut queued) = mpsc::channel(1);
        let mut phy = Phy {
            rx: VecDeque::new(),
            tx,
            mtu: 1500,
        };
        let now = Instant::from_millis(0);
        phy.transmit(now)
            .expect("room for a packet")
            .consume(4, |packet| packet.fill(1));
        assert!(phy.transmit(now).is_none(), "the queue is full");
        assert_eq!(queued.try_recv().unwrap(), vec![1; 4]);
        assert!(phy.transmit(now).is_some(), "the device took one");
    }

    /// crs-obsp: a device that says its MTU gives the stack's TCP that size, so an admin who
    /// raised the TUN's MTU gets bigger segments; otherwise nothing changes.
    #[test]
    fn the_stack_follows_the_devices_mtu() {
        assert_eq!(stack_mtu(0, 0), 1500, "nothing said: the default");
        assert_eq!(stack_mtu(1400, 0), 1400, "configured, the device silent");
        assert_eq!(stack_mtu(0, 9000), 9000);
        assert_eq!(stack_mtu(1400, 9000), 9000, "the device knows its link");
        assert_eq!(stack_mtu(0, 1400), 1400);
    }

    /// A segment from the app at `APP` to the destination at `DST`.
    fn app_segment(seq: u32, ack: Option<TcpSeqNumber>, control: TcpControl) -> Vec<u8> {
        let repr = TcpRepr {
            src_port: APP.port(),
            dst_port: DST.port(),
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack,
            window_len: 0xffff,
            // A scaled window (8 MiB): the app is never what holds the stack back here.
            window_scale: (control == TcpControl::Syn).then_some(7),
            max_seg_size: (control == TcpControl::Syn).then_some(1460),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let mut body = vec![0; repr.buffer_len()];
        repr.emit(
            &mut TcpPacket::new_unchecked(&mut body),
            &APP.ip().into(),
            &DST.ip().into(),
            &ChecksumCapabilities::default(),
        );
        ip_packet(APP.ip(), DST.ip(), IpProtocol::Tcp, &body)
    }

    const APP: SocketAddr =
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 0, 1)), 40000);
    const DST: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 0, 2)), 80);

    /// crs-hpvf: one turn of the engine sends what the socket has and the app's window allows,
    /// not one segment per `Interface::poll` (smoltcp 0.12 dispatches each socket once a call).
    /// Download used to go out about two segments per acknowledgement from the app.
    #[test]
    fn one_turn_sends_the_whole_window() {
        let (device, mut end) = crate::vpn::packet_device(256);
        let vpn = Arc::new(Vpn::new(
            &crate::vpn::VpnConfig::new(device.clone()),
            crate::log::stderr().clone(),
        ));
        let (to_channel, _for_channel) = mpsc::channel(QUEUE);
        let mut engine = Engine::new(&vpn, &device, 1500, to_channel);
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        socket
            .listen(IpListenEndpoint {
                addr: Some(DST.ip().into()),
                port: DST.port(),
            })
            .unwrap();
        let handle = engine.sockets.add(socket);

        // The handshake.
        engine
            .phy
            .rx
            .push_back(app_segment(1000, None, TcpControl::Syn));
        engine.poll();
        let syn_ack = end.from_tunnel.try_recv().expect("a SYN-ACK");
        let ip = Ip::parse(&syn_ack).unwrap();
        let theirs = TcpPacket::new_checked(ip.payload(&syn_ack))
            .unwrap()
            .seq_number();
        engine
            .phy
            .rx
            .push_back(app_segment(1001, Some(theirs + 1), TcpControl::None));
        engine.poll();
        let socket = engine.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.state(), tcp::State::Established);

        // A socket buffer of data, and one turn of the engine.
        let sent = socket.send_slice(&[7; TCP_BUFFER]).unwrap();
        assert_eq!(sent, TCP_BUFFER);
        engine.poll();
        let mut bytes = 0;
        while let Ok(packet) = end.from_tunnel.try_recv() {
            let ip = Ip::parse(&packet).unwrap();
            bytes += TcpPacket::new_checked(ip.payload(&packet))
                .unwrap()
                .payload()
                .len();
        }
        // Nagle may hold the last, partial segment back while the rest is in flight.
        assert!(
            bytes >= TCP_BUFFER - 1460,
            "one turn sent {bytes} of the {TCP_BUFFER} bytes the window allows"
        );
    }

    #[test]
    fn the_devices_mtu_is_kept_to_what_ip_can_carry() {
        assert_eq!(stack_mtu(0, 100), 576);
        assert_eq!(stack_mtu(0, 100_000), 65535);
    }
}
