//! User-space transport termination for managed IPv4 TCP and UDP flows.
//!
//! The TUN device carries IP packets, while the libreatrust transport APIs carry
//! byte streams/datagrams.  This module is the boundary between the two.  TCP
//! state is handled by smoltcp (including sequence numbers, retransmission and
//! FIN/RST handling); the old L3 path remains the fallback for ICMP, unknown
//! protocols, and resources that are not managed by the VPN.

use crate::error::{AtrError, AtrResult};
use crate::fake_dns::FakeIpPool;
use crate::vpn_engine::{TunIo, add_packet_information};
use reatrust::{AtrClient, L3Tunnel, RouteDecision, TcpTunnel, UdpTunnel};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmoltcpInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SOCKET_BUFFER: usize = 256 * 1024;
const MAX_UDP_FLOWS: usize = 512;
/// Bounded capacity for channels between flow tasks and the stack loop, so
/// a stalled peer cannot grow an in-memory queue without limit.
const FLOW_CHANNEL_CAPACITY: usize = 8;
/// UDP flows without traffic in either direction for this long are reaped,
/// so one-shot senders cannot exhaust the flow table permanently.
const UDP_FLOW_IDLE_TIMEOUT_MS: u64 = 60_000;
/// Datagrams buffered per UDP flow while connecting or waiting for the
/// tunnel writer.
const UDP_PENDING_DATAGRAMS: usize = 32;
/// Upper bound for the idle wait of the stack loop; also bounds how late the
/// close flag and UDP idle reaping are noticed.
/// How long an app may take to complete the TCP handshake with the local stack.
const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
const MAX_IDLE_WAIT: Duration = Duration::from_millis(250);
/// Listeners for destinations without traffic for this long are dropped to
/// release their buffers; they are re-created by the next packet.
const LISTENER_IDLE_TIMEOUT_MS: u64 = 5 * 60_000;
const LISTENER_SWEEP_INTERVAL_MS: u64 = 30_000;

enum StackEvent {
    Packet(Vec<u8>),
    Wake,
}

pub(crate) struct TunProtocolStack {
    input: SyncSender<StackEvent>,
    client: AtrClient,
    fake_pool: Option<Arc<FakeIpPool>>,
    close: Arc<AtomicBool>,
    worker: std::sync::Mutex<Option<thread::JoinHandle<()>>>,
}

impl TunProtocolStack {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        client: AtrClient,
        fake_pool: Option<Arc<FakeIpPool>>,
        local_ip: Ipv4Addr,
        device: Arc<dyn TunIo>,
        close: Arc<AtomicBool>,
        l3: Arc<L3Tunnel>,
        packet_information: bool,
        upload_bytes: Arc<AtomicU64>,
        upload_packets: Arc<AtomicU64>,
        download_bytes: Arc<AtomicU64>,
        download_packets: Arc<AtomicU64>,
    ) -> AtrResult<Self> {
        let (input, input_rx) = mpsc::sync_channel(512);
        let waker = StackWaker {
            runtime: reatrust::io_runtime().map_err(|e| AtrError::Internal(e.to_string()))?,
            tx: input.clone(),
            armed: Arc::new(AtomicBool::new(false)),
        };
        let worker_close = close.clone();
        let worker_client = client.clone();
        let worker_pool = fake_pool.clone();
        let worker = thread::Builder::new()
            .name("nulconnect-tun-transports".into())
            .spawn(move || {
                run_transport_stack(
                    local_ip,
                    device,
                    worker_close,
                    l3,
                    packet_information,
                    input_rx,
                    waker,
                    worker_client,
                    worker_pool,
                    upload_bytes,
                    upload_packets,
                    download_bytes,
                    download_packets,
                )
            })
            .map_err(|err| {
                AtrError::Internal(format!("failed to start TUN transport stack: {err}"))
            })?;
        Ok(Self {
            input,
            client,
            fake_pool,
            close,
            worker: std::sync::Mutex::new(Some(worker)),
        })
    }

    /// Returns true when the packet was accepted by the protocol stack.  A false
    /// result means the caller must send it through the raw L3 fallback.
    pub(crate) fn accept_packet(
        &self,
        packet: &[u8],
        routes: &mut HashMap<(u8, Ipv4Addr, u16), bool>,
    ) -> bool {
        let Some((protocol, destination, port)) = ipv4_protocol_and_port(packet) else {
            return false;
        };
        // Fake addresses stand for domain resources and are never routable
        // by address. TCP goes to the stack, which resolves the domain when
        // the connection is opened and resets it if the domain is not
        // managed for that port. Nothing else can be carried by name.
        if self.fake_pool.is_some() && FakeIpPool::contains(destination) {
            if protocol == 6 {
                return self.enqueue_packet(packet);
            }
            reatrust::log_write(&format!(
                "[NulConnect][FakeDNS] dropped protocol {protocol} packet to fake address {destination}:{port}"
            ));
            return true;
        }
        if !matches!(protocol, 6 | 17) {
            return false;
        }
        // The uplink worker owns this cache for exactly one immutable snapshot.
        // Use the stable routing API on misses so helper also builds against
        // previously released libreatrust versions.
        if routes.len() >= 4096 {
            routes.clear();
        }
        let managed = *routes
            .entry((protocol, destination, port))
            .or_insert_with(|| {
                let host = destination.to_string();
                let route = if protocol == 6 {
                    self.client.route_tcp(&host, port)
                } else {
                    self.client.route_udp(&host, port)
                };
                matches!(route, RouteDecision::Managed(_))
            });
        if !managed {
            return false;
        }
        self.enqueue_packet(packet)
    }

    fn enqueue_packet(&self, packet: &[u8]) -> bool {
        // Apply backpressure to the TUN reader. The worker drops its receiver
        // on exit so shutdown also releases a blocked sender.
        self.input.send(StackEvent::Packet(packet.to_vec())).is_ok()
    }

    pub(crate) fn stop(&self) {
        self.close.store(true, Ordering::SeqCst);
        let _ = self.input.try_send(StackEvent::Wake);
        if let Some(worker) = self.worker.lock().unwrap().take() {
            let _ = worker.join();
        }
    }
}

impl Drop for TunProtocolStack {
    fn drop(&mut self) {
        self.stop();
    }
}

struct StackDevice {
    incoming: VecDeque<Vec<u8>>,
    output: Arc<dyn TunIo>,
    packet_information: bool,
}

impl StackDevice {
    fn enqueue(&mut self, packet: Vec<u8>) {
        self.incoming.push_back(packet);
    }
}

impl Device for StackDevice {
    type RxToken<'a>
        = StackRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = StackTxToken
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmoltcpInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.incoming.pop_front().map(|packet| {
            (
                StackRxToken { packet },
                StackTxToken {
                    output: self.output.clone(),
                    packet_information: self.packet_information,
                },
            )
        })
    }

    fn transmit(&mut self, _timestamp: SmoltcpInstant) -> Option<Self::TxToken<'_>> {
        Some(StackTxToken {
            output: self.output.clone(),
            packet_information: self.packet_information,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 65_535;
        capabilities.max_burst_size = Some(1);
        capabilities
    }
}

struct StackRxToken {
    packet: Vec<u8>,
}

impl RxToken for StackRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.packet)
    }
}

struct StackTxToken {
    output: Arc<dyn TunIo>,
    packet_information: bool,
}

impl TxToken for StackTxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        let packet = add_packet_information(&packet, self.packet_information);
        let _ = self.output.send_packet(&packet);
        result
    }
}

/// Signals the stack loop that a flow task produced work (data, a connect
/// result, free upload capacity). Repeated wakes before the loop runs again
/// collapse into one event.
#[derive(Clone)]
struct StackWaker {
    runtime: &'static tokio::runtime::Handle,
    tx: SyncSender<StackEvent>,
    armed: Arc<AtomicBool>,
}

impl StackWaker {
    fn wake(&self) {
        if !self.armed.swap(true, Ordering::SeqCst) {
            let _ = self.tx.try_send(StackEvent::Wake);
        }
    }

    fn rearm(&self) {
        self.armed.store(false, Ordering::SeqCst);
    }
}

struct TcpFlow {
    tasks: tokio::task::JoinSet<()>,
    /// When the app's SYN was accepted (milliseconds, `now_millis`).
    started_ms: u64,
    closing_since: Option<Instant>,
    remote: Option<Arc<TcpTunnel>>,
    /// Data read from the tunnel; `None` until the tunnel is connected.
    remote_rx: Option<flume::Receiver<Vec<u8>>>,
    /// A chunk only partly written into the app-facing socket.
    download_pending: Option<(Vec<u8>, usize)>,
    /// The tunnel reached end of stream; send FIN once everything received
    /// before it has been delivered.
    remote_eof: bool,
    fin_sent: bool,
    remote_tx: Option<flume::Sender<Vec<u8>>>,
    remote_write_rx: Option<flume::Receiver<Vec<u8>>>,
    connect_rx: Option<flume::Receiver<AtrResult<Arc<TcpTunnel>>>>,
    /// Upload chunks queued for the writer task; gates how much the stack
    /// loop drains from the app-facing socket.
    upload_pending: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
}

struct UdpFlow {
    // Dropping the flow cancels its reader/writer, releasing the UDP registration.
    _tasks: tokio::task::JoinSet<()>,
    local: Ipv4Addr,
    local_port: u16,
    remote_rx: flume::Receiver<Vec<u8>>,
    upload_tx: flume::Sender<Vec<u8>>,
    last_activity: u64,
}

/// Listening sockets keyed by destination. A listener is re-created on
/// demand for every packet, so unused ones can be dropped to release their
/// buffers.
#[derive(Default)]
struct Listeners {
    by_target: HashMap<(Ipv4Addr, u16), SocketHandle>,
    by_handle: HashMap<SocketHandle, (Ipv4Addr, u16)>,
    last_used: HashMap<(Ipv4Addr, u16), u64>,
}

impl Listeners {
    fn insert(&mut self, target: (Ipv4Addr, u16), handle: SocketHandle) {
        self.by_target.insert(target, handle);
        self.by_handle.insert(handle, target);
    }

    fn remove_handle(&mut self, handle: SocketHandle) -> Option<(Ipv4Addr, u16)> {
        let target = self.by_handle.remove(&handle)?;
        self.by_target.remove(&target);
        Some(target)
    }

    fn touch(&mut self, target: (Ipv4Addr, u16), now: u64) {
        self.last_used.insert(target, now);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_transport_stack(
    local_ip: Ipv4Addr,
    device: Arc<dyn TunIo>,
    close: Arc<AtomicBool>,
    l3: Arc<L3Tunnel>,
    packet_information: bool,
    input_rx: Receiver<StackEvent>,
    waker: StackWaker,
    client: AtrClient,
    fake_pool: Option<Arc<FakeIpPool>>,
    upload_bytes: Arc<AtomicU64>,
    upload_packets: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
    download_packets: Arc<AtomicU64>,
) {
    let mut phy = StackDevice {
        incoming: VecDeque::new(),
        output: device,
        packet_information,
    };
    // smoltcp timers need a monotonic clock; the wall clock can jump on
    // sleep/wake or NTP adjustments.
    let started = Instant::now();
    let smoltcp_now = || SmoltcpInstant::from_millis(started.elapsed().as_millis() as i64);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut phy, smoltcp_now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::v4(
                local_ip.octets()[0],
                local_ip.octets()[1],
                local_ip.octets()[2],
                local_ip.octets()[3],
            ),
            32,
        ));
    });
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_listeners = Listeners::default();
    let mut tcp_flows = HashMap::<SocketHandle, TcpFlow>::new();
    let mut udp_listeners = Listeners::default();
    let mut udp_flows = HashMap::<(SocketHandle, Ipv4Addr, u16), UdpFlow>::new();
    let mut tcp_recv_buffer = vec![0u8; 64 * 1024];
    let mut next_listener_sweep = now_millis() + LISTENER_SWEEP_INTERVAL_MS;
    let mut next_event: Option<StackEvent> = None;

    while !close.load(Ordering::SeqCst) {
        waker.rearm();
        let now_ms = now_millis();
        // Everything in the channel was already classified as managed by
        // `accept_packet`; only the destination is needed here.
        let events = next_event
            .take()
            .into_iter()
            .chain(std::iter::from_fn(|| input_rx.try_recv().ok()));
        let mut accepted = Vec::new();
        for event in events.take(64) {
            let StackEvent::Packet(packet) = event else {
                continue;
            };
            if let Some((protocol, destination, port)) = ipv4_protocol_and_port(&packet) {
                match protocol {
                    6 => {
                        ensure_tcp_listener(&mut sockets, &mut tcp_listeners, destination, port);
                        tcp_listeners.touch((destination, port), now_ms);
                    }
                    17 => {
                        ensure_udp_listener(&mut sockets, &mut udp_listeners, destination, port);
                        udp_listeners.touch((destination, port), now_ms);
                    }
                    _ => continue,
                }
                phy.enqueue(packet);
                iface.poll_ingress_single(smoltcp_now(), &mut phy, &mut sockets);
                if protocol == 6 {
                    replenish_listener(
                        &mut sockets,
                        &mut tcp_listeners,
                        (destination, port),
                        &mut accepted,
                    );
                }
                upload_packets.fetch_add(1, Ordering::Relaxed);
            }
        }

        let _ = iface.poll(smoltcp_now(), &mut phy, &mut sockets);
        process_tcp(
            &client,
            fake_pool.as_deref(),
            &mut sockets,
            accepted,
            &mut tcp_flows,
            &mut tcp_recv_buffer,
            &waker,
            &upload_bytes,
            &download_bytes,
        );
        process_udp(
            &l3,
            &mut sockets,
            &udp_listeners,
            &mut udp_flows,
            &waker,
            &upload_bytes,
            &download_bytes,
        );
        let now = smoltcp_now();
        let _ = iface.poll(now, &mut phy, &mut sockets);

        if now_ms >= next_listener_sweep {
            next_listener_sweep = now_ms + LISTENER_SWEEP_INTERVAL_MS;
            sweep_idle_listeners(
                &mut sockets,
                &mut tcp_listeners,
                &mut udp_listeners,
                &udp_flows,
                now_ms,
            );
        }

        // Sleep until smoltcp needs a timer, a packet arrives or a flow
        // task has work; never spin while idle.
        let wait = iface
            .poll_delay(now, &sockets)
            .map(|delay| Duration::from_millis(delay.total_millis()))
            .unwrap_or(MAX_IDLE_WAIT)
            .min(MAX_IDLE_WAIT);
        match input_rx.recv_timeout(wait) {
            Ok(event) => next_event = Some(event),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    // Flow-owned task sets cancel both directions on removal or shutdown.
    let _ = download_packets;
}

fn sweep_idle_listeners(
    sockets: &mut SocketSet<'static>,
    tcp: &mut Listeners,
    udp: &mut Listeners,
    udp_flows: &HashMap<(SocketHandle, Ipv4Addr, u16), UdpFlow>,
    now: u64,
) {
    let idle = |listeners: &Listeners, target: &(Ipv4Addr, u16)| {
        listeners
            .last_used
            .get(target)
            .is_none_or(|used| now.saturating_sub(*used) >= LISTENER_IDLE_TIMEOUT_MS)
    };

    let stale_tcp: Vec<_> = tcp
        .by_handle
        .iter()
        .filter(|(handle, target)| {
            idle(tcp, target) && sockets.get::<tcp::Socket>(**handle).state() == tcp::State::Listen
        })
        .map(|(handle, _)| *handle)
        .collect();
    for handle in stale_tcp {
        if let Some(target) = tcp.remove_handle(handle) {
            tcp.last_used.remove(&target);
        }
        sockets.remove(handle);
    }

    let stale_udp: Vec<_> = udp
        .by_handle
        .iter()
        .filter(|(handle, target)| {
            idle(udp, target)
                && !udp_flows
                    .keys()
                    .any(|(flow_handle, _, _)| flow_handle == *handle)
        })
        .map(|(handle, _)| *handle)
        .collect();
    for handle in stale_udp {
        if let Some(target) = udp.remove_handle(handle) {
            udp.last_used.remove(&target);
        }
        sockets.remove(handle);
    }
}

type AcceptedTcp = (SocketHandle, (Ipv4Addr, u16));

// A listening smoltcp socket becomes the connection on the first SYN.
// Replace it before the next packet, including SYNs in the same TUN batch.
fn replenish_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut Listeners,
    target: (Ipv4Addr, u16),
    accepted: &mut Vec<AcceptedTcp>,
) {
    let Some(&handle) = listeners.by_target.get(&target) else {
        return;
    };
    if sockets.get::<tcp::Socket>(handle).is_active() {
        listeners.remove_handle(handle);
        accepted.push((handle, target));
        ensure_tcp_listener(sockets, listeners, target.0, target.1);
    }
}

fn ensure_tcp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut Listeners,
    target: Ipv4Addr,
    port: u16,
) {
    if listeners.by_target.contains_key(&(target, port)) {
        return;
    }
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER]),
        tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER]),
    );
    // Interactive TCP flows (ssh/tmux keystrokes, etc.) are small and latency
    // sensitive. smoltcp's Nagle algorithm combined with the peer's delayed
    // ACKs can stall single-keystroke segments for tens to hundreds of
    // milliseconds, so disable it for this locally-terminated socket.
    socket.set_nagle_enabled(false);
    let handle = sockets.add(socket);
    let socket = sockets.get_mut::<tcp::Socket>(handle);
    if socket
        .listen(IpListenEndpoint {
            addr: Some(IpAddress::v4(
                target.octets()[0],
                target.octets()[1],
                target.octets()[2],
                target.octets()[3],
            )),
            port,
        })
        .is_ok()
    {
        listeners.insert((target, port), handle);
    } else {
        let _ = sockets.remove(handle);
    }
}

fn ensure_udp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut Listeners,
    target: Ipv4Addr,
    port: u16,
) {
    if listeners.by_target.contains_key(&(target, port)) {
        return;
    }
    let socket = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; SOCKET_BUFFER]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; SOCKET_BUFFER]),
    );
    let handle = sockets.add(socket);
    let socket = sockets.get_mut::<udp::Socket>(handle);
    if socket
        .bind(IpListenEndpoint {
            addr: Some(IpAddress::v4(
                target.octets()[0],
                target.octets()[1],
                target.octets()[2],
                target.octets()[3],
            )),
            port,
        })
        .is_ok()
    {
        listeners.insert((target, port), handle);
    } else {
        let _ = sockets.remove(handle);
    }
}

#[allow(clippy::too_many_arguments)]
fn process_tcp(
    client: &AtrClient,
    fake_pool: Option<&FakeIpPool>,
    sockets: &mut SocketSet<'static>,
    accepted: Vec<AcceptedTcp>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    recv_buffer: &mut [u8],
    waker: &StackWaker,
    upload_bytes: &Arc<AtomicU64>,
    download_bytes: &Arc<AtomicU64>,
) {
    for (handle, (target_ip, target_port)) in accepted {
        if !sockets.get::<tcp::Socket>(handle).is_active() {
            sockets.remove(handle);
            continue;
        }
        let (connect_tx, connect_rx) = flume::bounded(1);
        let client = client.clone();
        // A fake address stands for a domain: connect by name so the gateway
        // resolves it. An address whose mapping is gone stays an IP string and
        // is refused by the route check below.
        let target = fake_pool
            .and_then(|pool| pool.domain_for(target_ip))
            .unwrap_or_else(|| target_ip.to_string());
        let connect_waker = waker.clone();
        waker.runtime.spawn_blocking(move || {
            if connect_tx.is_disconnected() {return;}
            let result = match client.route_tcp(&target, target_port) {
                RouteDecision::Managed(_) => TcpTunnel::connect(&client, &target, target_port)
                    .map(Arc::new)
                    .map_err(|e| AtrError::NetworkFailed(e.to_string())),
                RouteDecision::Direct => Err(AtrError::NotFound(format!(
                    "resource not managed for {target}:{target_port}"
                ))),
            };
            if let Err(err) = &result {
                reatrust::log_write(&format!(
                    "[NulConnect][Stack] tcp connect {target}:{target_port} (via {target_ip}) failed: {err}"
                ));
            }
            let _ = connect_tx.send(result);
            connect_waker.wake();
        });
        let (remote_tx, remote_write_rx) = flume::bounded(FLOW_CHANNEL_CAPACITY);
        flows.insert(
            handle,
            TcpFlow {
                tasks: tokio::task::JoinSet::new(),
                started_ms: now_millis(),
                closing_since: None,
                remote: None,
                remote_rx: None,
                download_pending: None,
                remote_eof: false,
                fin_sent: false,
                remote_tx: Some(remote_tx),
                remote_write_rx: Some(remote_write_rx),
                connect_rx: Some(connect_rx),
                upload_pending: Arc::new(AtomicUsize::new(0)),
                closed: Arc::new(AtomicBool::new(false)),
            },
        );
    }

    for (&handle, flow) in flows.iter_mut() {
        if let Some(connect_rx) = &flow.connect_rx {
            match connect_rx.try_recv() {
                Ok(Ok(remote)) => {
                    start_tcp_tasks(flow, &remote, waker);
                    flow.remote = Some(remote);
                    flow.connect_rx = None;
                }
                Ok(Err(_)) | Err(flume::TryRecvError::Disconnected) => {
                    sockets.get_mut::<tcp::Socket>(handle).abort();
                    flow.connect_rx = None;
                    flow.closed.store(true, Ordering::SeqCst);
                }
                Err(flume::TryRecvError::Empty) => {}
            }
        }

        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if flow.remote.is_some() {
            // The writer task paces itself on the tunnel socket, so stop
            // draining the app-facing socket once too much upload data is
            // queued: the TCP window closes instead of buffering here.
            while flow.upload_pending.load(Ordering::Relaxed) < FLOW_CHANNEL_CAPACITY {
                let Some(tx) = &flow.remote_tx else { break };
                let n = match socket.recv_slice(recv_buffer) {
                    Ok(n) if n > 0 => n,
                    _ => break,
                };
                flow.upload_pending.fetch_add(1, Ordering::Relaxed);
                if tx.try_send(recv_buffer[..n].to_vec()).is_ok() {
                    upload_bytes.fetch_add(n as u64, Ordering::Relaxed);
                } else {
                    // The writer task is gone; the upload direction is dead.
                    flow.upload_pending.fetch_sub(1, Ordering::Relaxed);
                    flow.remote_tx = None;
                    socket.abort();
                    flow.closed.store(true, Ordering::SeqCst);
                    break;
                }
            }

            deliver_download(flow, socket, download_bytes);
        }

        let state = socket.state();
        let expired = if matches!(
            state,
            tcp::State::LastAck | tcp::State::Closing | tcp::State::FinWait1 | tcp::State::FinWait2
        ) {
            flow.closing_since
                .get_or_insert_with(Instant::now)
                .elapsed()
                >= Duration::from_secs(120)
        } else {
            false
        };
        if expired || tcp_flow_finished(state, now_millis().saturating_sub(flow.started_ms)) {
            flow.closed.store(true, Ordering::SeqCst);
        }
    }

    let dead: Vec<_> = flows
        .iter()
        .filter(|(_, flow)| flow.closed.load(Ordering::SeqCst))
        .map(|(handle, _)| *handle)
        .collect();
    for handle in dead {
        flows.remove(&handle);
        let _ = sockets.remove(handle);
    }
}

// LastAck and Closing still need egress and retransmission even when
// neither direction is accessible to the application.
fn tcp_flow_finished(state: tcp::State, age_ms: u64) -> bool {
    match state {
        tcp::State::Closed | tcp::State::TimeWait => true,
        tcp::State::SynReceived | tcp::State::SynSent => age_ms > HANDSHAKE_TIMEOUT_MS,
        _ => false,
    }
}

fn start_tcp_tasks(flow: &mut TcpFlow, remote: &Arc<TcpTunnel>, waker: &StackWaker) {
    let reader = remote.clone();
    let wake = waker.clone();
    let (tx, rx) = flume::bounded(FLOW_CHANNEL_CAPACITY);
    flow.remote_rx = Some(rx);
    flow.tasks.spawn_on(
        async move {
            while let Ok(Some(data)) = reader.recv_chunk().await {
                if tx.send_async(data).await.is_err() {
                    break;
                }
                wake.wake();
            }
            drop(tx);
            wake.wake();
        },
        waker.runtime,
    );
    if let Some(rx) = flow.remote_write_rx.take() {
        let writer = remote.clone();
        let closed = flow.closed.clone();
        let pending = flow.upload_pending.clone();
        let wake = waker.clone();
        flow.tasks.spawn_on(
            async move {
                while let Ok(data) = rx.recv_async().await {
                    if writer.send_chunk(data).await.is_err() {
                        closed.store(true, Ordering::Release);
                        wake.wake();
                        break;
                    }
                    pending.fetch_sub(1, Ordering::Release);
                    wake.wake();
                }
            },
            waker.runtime,
        );
    }
}

/// Moves tunnel data into the app-facing socket without losing bytes:
/// whatever does not fit stays pending until the app reads and the send
/// buffer drains. After the tunnel ends, the socket is closed with a FIN.
fn deliver_download(flow: &mut TcpFlow, socket: &mut tcp::Socket, download_bytes: &AtomicU64) {
    loop {
        if flow.download_pending.is_none() {
            let Some(remote_rx) = &flow.remote_rx else {
                return;
            };
            match remote_rx.try_recv() {
                Ok(data) => flow.download_pending = Some((data, 0)),
                Err(flume::TryRecvError::Empty) => break,
                Err(flume::TryRecvError::Disconnected) => {
                    flow.remote_eof = true;
                    break;
                }
            }
        }
        let Some((data, offset)) = flow.download_pending.as_mut() else {
            break;
        };
        if !socket.can_send() {
            break;
        }
        let written = socket.send_slice(&data[*offset..]).unwrap_or(0);
        download_bytes.fetch_add(written as u64, Ordering::Relaxed);
        *offset += written;
        if *offset < data.len() {
            break;
        }
        flow.download_pending = None;
    }

    if flow.remote_eof && flow.download_pending.is_none() && !flow.fin_sent {
        socket.close();
        flow.fin_sent = true;
    }
}

fn process_udp(
    l3: &Arc<L3Tunnel>,
    sockets: &mut SocketSet<'static>,
    listeners: &Listeners,
    flows: &mut HashMap<(SocketHandle, Ipv4Addr, u16), UdpFlow>,
    waker: &StackWaker,
    upload_bytes: &Arc<AtomicU64>,
    download_bytes: &Arc<AtomicU64>,
) {
    let now = now_millis();
    for (&(target, port), &handle) in &listeners.by_target {
        let socket = sockets.get_mut::<udp::Socket>(handle);
        while let Ok((data, meta)) = socket.recv() {
            let IpAddress::Ipv4(local) = meta.endpoint.addr;
            let key = (handle, local, meta.endpoint.port);
            if !flows.contains_key(&key) && flows.len() < MAX_UDP_FLOWS {
                let Ok(tunnel) = l3.open_udp(target, port) else {
                    continue;
                };
                flows.insert(
                    key,
                    udp_flow(Arc::new(tunnel), local, meta.endpoint.port, now, waker),
                );
            }
            if let Some(flow) = flows.get_mut(&key) {
                flow.last_activity = now;
                if flow.upload_tx.try_send(data.to_vec()).is_ok() {
                    upload_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
            }
        }
    }
    // Scan each flow once, independently of the number of listener sockets.
    flows.retain(|&(handle, _, _), flow| {
        let socket = sockets.get_mut::<udp::Socket>(handle);
        for _ in 0..FLOW_CHANNEL_CAPACITY {
            match flow.remote_rx.try_recv() {
                Ok(data) => {
                    flow.last_activity = now;
                    let endpoint = IpEndpoint::new(IpAddress::Ipv4(flow.local), flow.local_port);
                    if socket.send_slice(&data, endpoint).is_ok() {
                        download_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    }
                }
                Err(flume::TryRecvError::Empty) => break,
                Err(flume::TryRecvError::Disconnected) => return false,
            }
        }
        !udp_flow_expired(flow.upload_tx.is_disconnected(), flow.last_activity, now)
    });
}

fn udp_flow(
    tunnel: Arc<UdpTunnel>,
    local: Ipv4Addr,
    local_port: u16,
    last_activity: u64,
    waker: &StackWaker,
) -> UdpFlow {
    let mut tasks = tokio::task::JoinSet::new();
    let (incoming, remote_rx) = flume::bounded(FLOW_CHANNEL_CAPACITY);
    let (upload_tx, upload) = flume::bounded(UDP_PENDING_DATAGRAMS);
    let reader = tunnel.clone();
    let wake = waker.clone();
    tasks.spawn_on(
        async move {
            while let Ok(data) = reader.recv_datagram().await {
                if incoming.send_async(data).await.is_err() {
                    break;
                }
                wake.wake();
            }
            drop(incoming);
            wake.wake();
        },
        waker.runtime,
    );
    let wake = waker.clone();
    tasks.spawn_on(
        async move {
            while let Ok(data) = upload.recv_async().await {
                if tunnel.send_datagram(data).await.is_err() {
                    break;
                }
            }
            drop(upload);
            wake.wake();
        },
        waker.runtime,
    );
    UdpFlow {
        _tasks: tasks,
        local,
        local_port,
        remote_rx,
        upload_tx,
        last_activity,
    }
}

fn ipv4_protocol_and_port(packet: &[u8]) -> Option<(u8, Ipv4Addr, u16)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    if header_len < 20 || packet.len() < header_len {
        return None;
    }
    let protocol = packet[9];
    if !matches!(protocol, 6 | 17) || packet.len() < header_len + 4 {
        return Some((
            protocol,
            Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            0,
        ));
    }
    Some((
        protocol,
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]),
    ))
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn udp_flow_expired(closed: bool, last_activity: u64, now: u64) -> bool {
    closed || now.saturating_sub(last_activity) >= UDP_FLOW_IDLE_TIMEOUT_MS
}

#[cfg(test)]
mod tests {
    use super::UDP_FLOW_IDLE_TIMEOUT_MS;
    use super::ipv4_protocol_and_port;
    use super::udp_flow_expired;
    use super::{HANDSHAKE_TIMEOUT_MS, TcpFlow, deliver_download, tcp_flow_finished};
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::phy::{Loopback, Medium};
    use smoltcp::socket::tcp;
    use smoltcp::socket::tcp::State;
    use smoltcp::time::Instant as SmoltcpInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    #[test]
    fn dropping_udp_flows_cancels_both_tasks_and_releases_registrations() {
        let mut client = reatrust::AtrClient::new(reatrust::ClientConfig {
            server_host: "localhost".into(),
            server_port: 443,
            ..Default::default()
        })
        .unwrap();
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let mut snapshot = reatrust::ResourceSnapshot::default();
        snapshot.ip_resources.push(reatrust::IpResource {
            ip_min: peer,
            ip_max: peer,
            port_min: 53,
            port_max: 53,
            protocol: "udp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });
        client.set_resource(snapshot);
        let l3 = Arc::new(client.open_l3_tunnel().unwrap());
        let waker = super::StackWaker {
            runtime: reatrust::io_runtime().unwrap(),
            tx: std::sync::mpsc::sync_channel(1).0,
            armed: Arc::default(),
        };
        let flows: Vec<_> = (0..128)
            .map(|i| {
                let remote = Arc::new(l3.open_udp(peer, 53).unwrap());
                super::udp_flow(remote, Ipv4Addr::LOCALHOST, 20000 + i, 0, &waker)
            })
            .collect();
        assert_eq!(Arc::strong_count(&l3), 129);
        drop(flows);
        let start = std::time::Instant::now();
        while Arc::strong_count(&l3) > 1 {
            assert!(start.elapsed() < std::time::Duration::from_secs(3));
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        l3.close().unwrap();
    }

    #[test]
    fn a_flow_is_not_finished_while_its_handshake_is_running() {
        // Regression: SYN-RECEIVED has neither send nor receive open, and
        // treating that as "finished" killed every flow at birth.
        assert!(!tcp_flow_finished(State::SynReceived, 0));
        assert!(!tcp_flow_finished(State::SynSent, 1_000));
        assert!(tcp_flow_finished(
            State::SynReceived,
            HANDSHAKE_TIMEOUT_MS + 1
        ));
    }

    #[test]
    fn closing_flows_survive_until_fin_ack() {
        assert!(!tcp_flow_finished(State::Established, 0));
        assert!(!tcp_flow_finished(State::CloseWait, 0));
        assert!(!tcp_flow_finished(State::FinWait2, 0));
        assert!(!tcp_flow_finished(State::LastAck, 0));
        assert!(tcp_flow_finished(State::TimeWait, 0));
        assert!(tcp_flow_finished(State::Closed, 0));
    }

    #[test]
    fn concurrent_syns_to_the_same_target_are_accepted() {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmoltcpInstant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8));
        });
        let mut sockets = SocketSet::new(vec![]);
        let small = || tcp::SocketBuffer::new(vec![0; 4096]);
        let mut listeners = super::Listeners::default();
        let dst = Ipv4Addr::LOCALHOST;
        super::ensure_tcp_listener(&mut sockets, &mut listeners, dst, 1234);
        super::ensure_tcp_listener(&mut sockets, &mut listeners, dst, 1234);
        let server = listeners.by_target[&(dst, 1234)];
        let client = sockets.add(tcp::Socket::new(small(), small()));
        sockets
            .get_mut::<tcp::Socket>(client)
            .connect(iface.context(), (IpAddress::v4(127, 0, 0, 1), 1234), 50000)
            .unwrap();
        let client2 = sockets.add(tcp::Socket::new(small(), small()));
        sockets
            .get_mut::<tcp::Socket>(client2)
            .connect(iface.context(), (IpAddress::v4(127, 0, 0, 1), 1234), 50001)
            .unwrap();
        let mut accepted = Vec::new();
        for tick in 1..=10 {
            let now = SmoltcpInstant::from_millis(tick);
            iface.poll_egress(now, &mut device, &mut sockets);
            while !matches!(
                iface.poll_ingress_single(now, &mut device, &mut sockets),
                smoltcp::iface::PollIngressSingleResult::None
            ) {
                super::replenish_listener(&mut sockets, &mut listeners, (dst, 1234), &mut accepted);
            }
        }
        assert_eq!(accepted.len(), 2);
        for h in [server, client, client2] {
            assert_eq!(sockets.get::<tcp::Socket>(h).state(), State::Established);
        }
    }

    #[test]
    fn last_ack_delivers_queued_reply() {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmoltcpInstant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8));
        });
        let mut sockets = SocketSet::new(vec![]);
        let small = || tcp::SocketBuffer::new(vec![0; 4096]);
        let server = sockets.add(tcp::Socket::new(small(), small()));
        let client = sockets.add(tcp::Socket::new(small(), small()));
        sockets.get_mut::<tcp::Socket>(server).listen(1234).unwrap();
        let mut clock = 0i64;
        let mut poll = |iface: &mut Interface, device: &mut Loopback, sockets: &mut SocketSet| {
            clock += 1;
            iface.poll(SmoltcpInstant::from_millis(clock), device, sockets);
        };
        sockets
            .get_mut::<tcp::Socket>(client)
            .connect(iface.context(), (IpAddress::v4(127, 0, 0, 1), 1234), 50000)
            .unwrap();
        for _ in 0..10 {
            poll(&mut iface, &mut device, &mut sockets);
        }
        assert!(sockets.get::<tcp::Socket>(server).may_send());

        sockets.get_mut::<tcp::Socket>(client).close();
        for _ in 0..10 {
            poll(&mut iface, &mut device, &mut sockets);
        }
        let sock = sockets.get_mut::<tcp::Socket>(server);
        assert_eq!(sock.state(), State::CloseWait);
        sock.send_slice(b"reply").unwrap();
        sock.close();
        assert_eq!(sock.state(), State::LastAck);
        if tcp_flow_finished(sock.state(), 0) {
            sockets.remove(server);
        }
        for _ in 0..10 {
            poll(&mut iface, &mut device, &mut sockets);
        }
        assert_eq!(sockets.get::<tcp::Socket>(client).recv_queue(), 5);
    }
    #[test]
    fn download_survives_partial_writes_and_ends_with_fin() {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmoltcpInstant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8));
        });
        let mut sockets = SocketSet::new(vec![]);
        let small = || tcp::SocketBuffer::new(vec![0; 4096]);
        let server = sockets.add(tcp::Socket::new(small(), small()));
        let client = sockets.add(tcp::Socket::new(small(), small()));
        sockets.get_mut::<tcp::Socket>(server).listen(1234).unwrap();
        let mut clock = 0i64;
        let mut poll = |iface: &mut Interface, device: &mut Loopback, sockets: &mut SocketSet| {
            clock += 1;
            iface.poll(SmoltcpInstant::from_millis(clock), device, sockets);
        };
        sockets
            .get_mut::<tcp::Socket>(client)
            .connect(iface.context(), (IpAddress::v4(127, 0, 0, 1), 1234), 50000)
            .unwrap();
        for _ in 0..10 {
            poll(&mut iface, &mut device, &mut sockets);
        }
        assert!(sockets.get::<tcp::Socket>(server).may_send());

        // Tunnel data far larger than the 4 KiB socket buffers, in chunks
        // that never fit in one write.
        let expected: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let (tx, rx) = flume::bounded(64);
        let chunks: Vec<Vec<u8>> = expected.chunks(10_000).map(<[u8]>::to_vec).collect();
        std::thread::spawn(move || {
            for chunk in chunks {
                tx.send(chunk).unwrap();
            }
        });
        let mut flow = TcpFlow {
            tasks: tokio::task::JoinSet::new(),
            started_ms: 0,
            closing_since: None,
            remote: None,
            remote_rx: Some(rx),
            download_pending: None,
            remote_eof: false,
            fin_sent: false,
            remote_tx: None,
            remote_write_rx: None,
            connect_rx: None,
            upload_pending: Arc::new(AtomicUsize::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let counter = AtomicU64::new(0);
        let mut received = Vec::new();
        for _ in 0..100_000 {
            deliver_download(&mut flow, sockets.get_mut::<tcp::Socket>(server), &counter);
            poll(&mut iface, &mut device, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(client);
            let mut buf = [0u8; 1500];
            while let Ok(n) = socket.recv_slice(&mut buf) {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            if !socket.may_recv() {
                break;
            }
        }
        assert_eq!(received.len(), expected.len());
        assert!(received == expected, "stream corrupted");
        assert!(flow.fin_sent);
        assert!(
            !sockets.get::<tcp::Socket>(client).may_recv(),
            "FIN not delivered"
        );
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::Relaxed),
            expected.len() as u64
        );
    }

    #[test]
    fn parses_tcp_destination() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            ipv4_protocol_and_port(&packet),
            Some((6, Ipv4Addr::new(192, 0, 2, 10), 443))
        );
    }

    #[test]
    fn malformed_transport_packet_is_not_claimed_as_a_flow() {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[9] = 6;
        assert_eq!(
            ipv4_protocol_and_port(&packet),
            Some((6, Ipv4Addr::new(0, 0, 0, 0), 0))
        );
    }

    #[test]
    fn udp_flow_expires_only_after_idle_timeout() {
        let now = 1_000_000u64;
        assert!(!udp_flow_expired(
            false,
            now - UDP_FLOW_IDLE_TIMEOUT_MS + 1,
            now
        ));
        assert!(udp_flow_expired(false, now - UDP_FLOW_IDLE_TIMEOUT_MS, now));
        assert!(udp_flow_expired(false, 0, now));
    }

    #[test]
    fn udp_flow_expiry_handles_closed_and_clock_rollback() {
        let now = 1_000_000u64;
        assert!(!udp_flow_expired(false, now, now));
        assert!(udp_flow_expired(true, now, now));
        // A wall-clock rollback must not expire an active flow.
        assert!(!udp_flow_expired(false, now + 60_000, now));
    }
}
