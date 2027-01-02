use std::{
    cell::Cell,
    io::IoSliceMut,
    ops::DerefMut,
    sync::Arc,
    task::{Context, Poll},
};

use blake2::{Blake2b, Digest};
use futures::ready;
use generic_array::typenum::U32;
use quinn::{
    AsyncUdpSocket, TokioRuntime,
    udp::{RecvMeta, Transmit},
};
type Blake2b256 = Blake2b<U32>;

const SALT_LEN: usize = 8;

thread_local! {
    /// Reused per-thread encryption buffer for `Salamander::try_send`,
    /// avoiding a heap allocation on every transmitted QUIC packet.
    #[allow(clippy::missing_const_for_thread_local)]
    static TX_SCRATCH: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

pub(crate) struct SalamanderObfs {
    base_hasher: Blake2b256,
}

impl SalamanderObfs {
    /// Pre-hash the static key once so each packet only clones the mid-state
    /// and absorbs its 8-byte salt.
    pub fn new(key: Vec<u8>) -> Self {
        let mut base_hasher = Blake2b256::new();
        base_hasher.update(&key);
        Self { base_hasher }
    }

    pub fn obfs(&self, salt: &[u8], data: &mut [u8]) {
        let mut hasher = self.base_hasher.clone();
        hasher.update(salt);
        let key: [u8; 32] = hasher.finalize().into();

        // Release builds optimize for size and keep a byte loop as it is.
        let (words, remainder) = data.as_chunks_mut::<8>();
        let key_words = key.as_chunks::<8>().0.iter().cycle();
        for (dst, k) in words.iter_mut().zip(key_words) {
            *dst = (u64::from_ne_bytes(*dst) ^ u64::from_ne_bytes(*k)).to_ne_bytes();
        }
        let offset = words.len() % 4 * 8;
        for (dst, &k) in remainder.iter_mut().zip(&key[offset..]) {
            *dst ^= k;
        }
    }

    /// Appends the datagram for `data` to `out`.
    fn encrypt_into(&self, data: &[u8], out: &mut Vec<u8>) {
        let salt: [u8; SALT_LEN] = rand::random();
        out.extend_from_slice(&salt);
        let start = out.len();
        out.extend_from_slice(data);
        self.obfs(&salt, &mut out[start..]);
    }

    fn decrypt(&self, data: &mut [u8]) {
        assert!(data.len() > 8, "data len must > 8");

        let (salt, data) = data.split_at_mut(8);
        self.obfs(salt, data);
    }
}

pub struct Salamander {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: SalamanderObfs,
}

impl Salamander {
    pub fn new(socket: std::net::UdpSocket, key: Vec<u8>) -> std::io::Result<Self> {
        use quinn::Runtime;
        let inner = TokioRuntime.wrap_udp_socket(socket)?;

        std::io::Result::Ok(Self {
            inner,
            obfs: SalamanderObfs::new(key),
        })
    }

    pub fn from_abstract(inner: Arc<dyn AsyncUdpSocket>, key: Vec<u8>) -> Self {
        Self {
            inner,
            obfs: SalamanderObfs::new(key),
        }
    }
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl AsyncUdpSocket for Salamander {
    fn create_io_poller(
        self: std::sync::Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> std::io::Result<()> {
        let mut scratch = TX_SCRATCH.try_with(Cell::take).unwrap_or_default();
        scratch.clear();
        let mut v = transmit.to_owned();
        match transmit.segment_size {
            // Each segment leaves as a datagram of its own.
            Some(size) => {
                for segment in transmit.contents.chunks(size) {
                    self.obfs.encrypt_into(segment, &mut scratch);
                }
                v.segment_size = Some(size + SALT_LEN);
            }
            None => self.obfs.encrypt_into(transmit.contents, &mut scratch),
        }
        v.contents = &scratch;
        let res = self.inner.try_send(&v);
        // Release unexpectedly huge scratch buffers (e.g. GSO spikes).
        if scratch.capacity() > 64 * 1024 {
            scratch.clear();
            scratch.shrink_to(64 * 1024);
        }
        let _ = TX_SCRATCH.try_with(|cell| {
            // Keep whichever buffer holds larger capacity if a re-entrant
            // call ran while ours was checked out.
            let existing = cell.take();
            cell.set(if existing.capacity() >= scratch.capacity() {
                existing
            } else {
                scratch
            });
        });
        res
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let packet_nums = ready!(self.inner.poll_recv(cx, bufs, meta))?;

        let mut valid_count = 0;

        for i in 0..packet_nums {
            tracing::trace!(
                "meta addr {:?}, dst_ip: {:?}, len: {}, stride: {}",
                meta[i].addr,
                meta[i].dst_ip,
                meta[i].len,
                meta[i].stride,
            );

            let total_len = meta[i].len;
            let stride = meta[i].stride;
            let buf = bufs[i].deref_mut();
            let buf_len = buf.len();

            // Validate buffer bounds
            if total_len > buf_len {
                tracing::error!(
                    "invalid buffer: total_len={} > buf_len={}, addr={:?}",
                    total_len,
                    buf_len,
                    meta[i].addr
                );
                continue;
            }

            // Salamander packets must have at least 8 bytes (salt) + 1 byte
            // (data)
            if total_len <= 8 || stride <= 8 {
                tracing::debug!(
                    "invalid salamander packet: len={}, stride={}, addr={:?}",
                    total_len,
                    stride,
                    meta[i].addr
                );
                continue;
            }

            // Fast path: single packet (no GRO, typical on Windows/Mac)
            if total_len == stride {
                // Decrypt and strip the 8-byte salt prefix
                self.obfs.decrypt(&mut buf[..total_len]);
                buf.copy_within(8..total_len, 0);

                // Compact valid packets to the front
                if i != valid_count {
                    meta[valid_count] = meta[i];
                    bufs.swap(i, valid_count);
                }
                meta[valid_count].len = total_len - 8;
                meta[valid_count].stride = stride - 8;
                valid_count += 1;
                continue;
            }

            // Slow path: GRO-merged packets (Linux with GRO enabled)
            // When GRO is enabled, a single buffer may contain multiple
            // datagrams concatenated together, each of size `stride` (the last
            // one may be smaller). Each sub-datagram has its own 8-byte
            // salamander salt prefix that must be decrypted and stripped
            // independently.
            let mut read_offset = 0;
            let mut write_offset = 0;
            while read_offset < total_len {
                let seg_len = stride.min(total_len - read_offset);
                if seg_len <= 8 {
                    // Remaining segment too small to be valid
                    break;
                }

                // Ensure we don't read beyond buffer
                if read_offset + seg_len > buf_len {
                    tracing::error!(
                        "GRO segment out of bounds: read_offset={}, seg_len={}, \
                         buf_len={}",
                        read_offset,
                        seg_len,
                        buf_len
                    );
                    break;
                }

                // Decrypt this segment in place
                self.obfs
                    .decrypt(&mut buf[read_offset..read_offset + seg_len]);

                // Ensure we don't write beyond valid range
                let payload_len = seg_len - 8;
                if write_offset + payload_len > buf_len {
                    tracing::error!(
                        "GRO write out of bounds: write_offset={}, payload_len={}, \
                         buf_len={}",
                        write_offset,
                        payload_len,
                        buf_len
                    );
                    break;
                }

                // Copy decrypted payload (skip 8-byte salt) to compacted
                // position
                buf.copy_within(
                    read_offset + 8..read_offset + seg_len,
                    write_offset,
                );

                read_offset += seg_len;
                write_offset += payload_len;
            }

            // Only add to valid_count if we processed something
            if write_offset > 0 {
                // Compact valid packets to the front
                if i != valid_count {
                    meta[valid_count] = meta[i];
                    bufs.swap(i, valid_count);
                }
                meta[valid_count].len = write_offset;
                meta[valid_count].stride = stride - 8;
                valid_count += 1;
            }
        }

        Poll::Ready(Ok(valid_count))
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    /// Sizes the receive buffers. The inner socket merges datagrams, and what
    /// does not fit is lost.
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[tokio::test]
async fn segments_survive_the_round_trip() -> anyhow::Result<()> {
    let socket = || {
        let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        Salamander::new(socket, b"key".to_vec())
    };
    let (tx, rx) = (Arc::new(socket()?), socket()?);
    let segments = tx.max_transmit_segments().min(4);
    let sent: Vec<u8> = (0..segments * 1200 - 100)
        .map(|i| (i % 251) as u8)
        .collect();
    let mut poller = tx.clone().create_io_poller();
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
    tx.try_send(&Transmit {
        destination: rx.local_addr()?,
        ecn: None,
        contents: &sent,
        segment_size: (segments > 1).then_some(1200),
        src_ip: None,
    })?;

    let sent: Vec<_> = sent.chunks(1200).collect();
    let mut received = Vec::new();
    while received.len() < sent.len() {
        let mut buf = vec![0; 1500 * rx.max_receive_segments()];
        let mut meta = [RecvMeta::default()];
        let receive = std::future::poll_fn(|cx| {
            rx.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta)
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), receive).await??;
        let datagrams = buf[..meta[0].len].chunks(meta[0].stride);
        received.extend(datagrams.map(<[u8]>::to_vec));
    }
    assert_eq!(received, sent);
    Ok(())
}

#[test]
#[ignore = "crash on Windows"]
fn test_skip() {
    let mut data = b"12345678AA".to_vec();

    let obfs = SalamanderObfs::new(b"123456".to_vec());

    let bufs = &mut [IoSliceMut::new(&mut data)];
    bufs.iter_mut().filter(|x| x.len() > 8).for_each(|v| {
        obfs.decrypt(v);
        let data: &mut [u8] = v.as_mut();
        let data = &mut data[8..];
        unsafe {
            let b: IoSliceMut<'_> = std::mem::transmute(data);
            *v = b;
        }
        println!("{:?}", v);
    });
}

#[test]
fn test_obfs() -> anyhow::Result<()> {
    let key = b"obfs-secret-key";
    let obfs = SalamanderObfs::new(key.to_vec());
    let mut scratch = Vec::new();

    for len in [1usize, 3, 7, 31, 32, 33, 64, 1472] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        scratch.clear();
        obfs.encrypt_into(&data, &mut scratch);
        assert_eq!(scratch.len(), 8 + len);

        // Verify byte-exact compatibility with reference Blake2b256 XOR.
        let mut ref_hasher = Blake2b256::new();
        ref_hasher.update(key);
        ref_hasher.update(&scratch[..8]);
        let ref_key: [u8; 32] = ref_hasher.finalize().into();
        let expected_wire: Vec<u8> = data
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ ref_key[i % 32])
            .collect();
        assert_eq!(&scratch[8..], expected_wire.as_slice());

        let mut buf = scratch.clone();
        let res = &mut IoSliceMut::new(&mut buf);
        obfs.decrypt(res);
        assert_eq!(&res[8..], data.as_slice());
    }
    Ok(())
}
