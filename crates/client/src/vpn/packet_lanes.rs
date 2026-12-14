//! The stream mode's packet channel over QUIC datagrams (decision 0018 §7): the channel opens
//! on SSH, and each time a QUIC connection is attached it gains a datagram lane, registered by
//! name over a setup stream. A server that refuses the lane leaves the packets on the channel.

use chisel_core::log::Logger;
use chisel_core::vpn::PACKETS;
use chisel_tunnel::quic_flows::Lane;
use tokio::sync::mpsc;

use crate::connect::QuicSlot;
use crate::lanes::watch;

/// [`watch`] for as long as the packet channel is served: it never ends. Without QUIC there
/// is nothing to watch, and the channel carries every packet.
pub(super) async fn serve(quic: Option<QuicSlot>, lanes: mpsc::Sender<Lane>, log: &Logger) {
    if let Some(quic) = quic {
        watch(quic, PACKETS, lanes, log).await;
    }
    std::future::pending().await
}
