//! Hysteria2 protocol support: outbound client and inbound server, plus the
//! shared QUIC framing/codec, congestion control, and UDP fragmentation used by
//! both sides.

mod codec;
mod congestion;
mod datagram;
pub(crate) mod salamander;
mod udp_hop;

pub mod inbound;
pub mod outbound;

// Re-export the outbound surface at the module root for existing call sites
// (e.g. `hysteria2::Handler`, `hysteria2::HystOption`).
pub use outbound::{Handler, HystOption, Obfs, SalamanderObfs};

/// quinn's defaults (1.25 MB per stream) cap one stream at ~200 Mbit/s at 50 ms
/// RTT; match quic-go's larger windows.
fn set_windows(transport: &mut quinn::TransportConfig) {
    transport.stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(20 * 1024 * 1024));
    transport.send_window(20 * 1024 * 1024);
}
