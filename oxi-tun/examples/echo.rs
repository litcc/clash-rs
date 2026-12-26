//! In an isolated network, pass --device with a fresh name (e.g. utun42 on
//! macOS) to echo TCP and UDP sent to 192.0.2.2. Ctrl-C stops the tunnel.

use std::future::Ready;

use oxi_tun::{
    HandlerFactory, TcpAction, TcpStream, Tun, TunHandler, TunHost, TunOptions,
    UdpSocket,
};
use tokio::io::{self, AsyncWriteExt};

#[derive(Clone, Copy)]
struct Echo;

impl TunHost for Echo {
    type Network = ();
    type Registration = ();

    fn register(&self, _: u32) {}

    fn network_changes(&self) {}
}

impl HandlerFactory for Echo {
    type Handler = Self;

    async fn handler(&self) -> Self {
        *self
    }
}

impl TunHandler for Echo {
    fn binding_changed(&self) -> bool {
        false
    }

    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        TcpAction::<_, Ready<()>>::Forward(async move {
            let (mut reader, mut writer) = stream.split();
            if let Err(e) = io::copy(&mut reader, &mut writer).await {
                eprintln!("TCP echo failed: {e}");
            } else if let Err(e) = writer.shutdown().await {
                eprintln!("TCP shutdown failed: {e}");
            }
        })
    }

    async fn run_udp(self, socket: UdpSocket) {
        let (mut reader, mut writer) = socket.split();
        while let Some(mut packet) = reader.recv().await {
            std::mem::swap(&mut packet.local_addr, &mut packet.remote_addr);
            if let Err(e) = writer.send(packet).await {
                eprintln!("UDP echo failed: {e}");
                break;
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some("--device"), Some(device_id), None) =
        (args.next().as_deref(), args.next(), args.next())
    else {
        anyhow::bail!(
            "Usage: cargo run -p oxi-tun --example echo -- --device <name>"
        );
    };
    let options = TunOptions {
        enable: true,
        device_id,
        gateway: "198.18.0.1/30".parse()?,
        routes: vec!["192.0.2.2/32".parse()?],
        #[cfg(target_os = "freebsd")]
        route_table: 1,
        ..Default::default()
    };
    let tun = Tun::new(options, Echo);
    tun.start().await?;
    eprintln!("Echoing 192.0.2.2, press Ctrl-C to stop");
    let signal = tokio::signal::ctrl_c().await;
    tun.stop().await;
    signal?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use etherparse::{PacketBuilder, TcpSlice};
    use futures::{SinkExt, StreamExt};
    use oxi_tun::{NetStack, Packet};
    use std::time::Duration;
    use tokio::{sync::mpsc, time::timeout};

    const CLIENT: [u8; 4] = [198, 18, 0, 1];
    const SERVER: [u8; 4] = [192, 0, 2, 2];

    #[tokio::test]
    async fn tcp_echo_drains_after_peer_fin() -> anyhow::Result<()> {
        timeout(Duration::from_secs(3), async {
            let (stack, mut listener, _udp) = NetStack::new();
            let (mut tx, mut rx) = stack.split();
            let tcp = |seq| {
                PacketBuilder::ipv4(CLIENT, SERVER, 64).tcp(40000, 7, seq, 4096)
            };
            let mut wire = Vec::new();
            tcp(1).syn().write(&mut wire, &[])?;
            tx.send(Packet::new(wire)).await?;
            let stream = listener.next().await.context("no stream")?;
            let TcpAction::Forward(echo) = Echo.handler().await.on_tcp(stream)
            else {
                anyhow::bail!("stream rejected");
            };
            let syn_ack = rx.next().await.context("missing SYN-ACK")??;
            let tcp_reply = TcpSlice::from_slice(&syn_ack.data()[20..])?;
            assert!(tcp_reply.syn() && tcp_reply.ack());
            let ack = tcp_reply.sequence_number().wrapping_add(1);
            let mut wire = Vec::new();
            tcp(2).ack(ack).write(&mut wire, &[])?;
            tx.send(Packet::new(wire)).await?;
            let mut wire = Vec::new();
            tcp(2).ack(ack).fin().write(&mut wire, b"hello")?;
            tx.send(Packet::new(wire)).await?;
            echo.await;
            let mut reply = Vec::new();
            loop {
                let packet = rx.next().await.context("missing FIN")??;
                let segment = TcpSlice::from_slice(&packet.data()[20..])?;
                assert!(!segment.rst());
                reply.extend_from_slice(segment.payload());
                if segment.fin() {
                    break;
                }
            }
            assert_eq!(reply, b"hello");
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn udp_reverses_endpoints_and_releases_socket_on_cancel()
    -> anyhow::Result<()> {
        let (input, inbound) = mpsc::unbounded_channel();
        let (outbound, mut output) = mpsc::channel(1);
        let mut wire = Vec::new();
        PacketBuilder::ipv4(CLIENT, SERVER, 64)
            .udp(40000, 7)
            .write(&mut wire, b"hello")?;
        input.send(Packet::new(wire))?;
        {
            let mut echo = std::pin::pin!(
                Echo.handler()
                    .await
                    .run_udp(UdpSocket::new(inbound, outbound))
            );
            assert!(futures::poll!(&mut echo).is_pending());
            let mut expected = Vec::new();
            PacketBuilder::ipv4(SERVER, CLIENT, 20)
                .udp(7, 40000)
                .write(&mut expected, b"hello")?;
            assert_eq!(output.try_recv()?.data(), expected);
        }
        assert!(input.is_closed());
        assert!(output.is_closed());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires a disposable Linux network namespace with /dev/net/tun"]
    async fn tun_lifecycle_creates_and_removes_the_echo_device() -> anyhow::Result<()>
    {
        let name = "oxi_echo1991";
        let options = TunOptions {
            enable: true,
            device_id: format!("dev://{name}"),
            gateway: "198.18.0.1/30".parse()?,
            routes: vec!["192.0.2.2/32".parse()?],
            ..Default::default()
        };
        let tun = Tun::new(options, Echo);
        tun.start().await?;
        let present = || -> std::io::Result<bool> {
            Ok(std::fs::read_to_string("/proc/self/net/dev")?
                .lines()
                .any(|line| {
                    line.split_once(':')
                        .is_some_and(|(dev, _)| dev.trim() == name)
                }))
        };
        assert!(present()?);
        tun.stop().await;
        assert!(!present()?);
        Ok(())
    }
}
