//! smartgre - smart multi-path tunnel
//!
//! Up to six paths run at the same time: {IPv4, IPv6} x {GRE (proto 47), UDP, TCP}.
//! * Low loss  -> SPLIT: packets are spread round-robin over all paths that are up.
//! * High loss -> DUP  : every packet is sent on `--dup-copies` paths (default 2),
//!                       the receiver de-duplicates.
//! A path that stops answering probes (blocked protocol, dead route, ...) is marked
//! down automatically and skipped. TCP, UDP and ICMP inside the tunnel work because the
//! tunnel is an IP-layer TUN device. Zero external crates, Linux only.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::raw::{c_int, c_short, c_ulong, c_void};
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
use std::process::Command;
use std::sync::mpsc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- wire format
// our packet: 0..2 magic | 2 type | 3 path index | 4..8 session id | 8..16 seq | payload
const MAGIC: u16 = 0x5347;
const HDR: usize = 16;
const T_DATA: u8 = 0;
const T_PROBE: u8 = 1;
const T_REPLY: u8 = 2;

// GRE transport: 4 byte GRE header (flags/version = 0, protocol = GRE_PROTO) before our packet
const GRE_LEN: usize = 4;
const GRE_PROTO: u16 = 0x88B5; // IEEE local experimental ethertype

const MODE_SPLIT: u8 = 0;
const MODE_DUP: u8 = 1;

const RING: usize = 1024; // probe reply flags kept per path
const WIN: u64 = 8192; // de-duplication window (packets)
const MAX_PATHS: usize = 8;

#[derive(Clone, Copy, PartialEq)]
enum Tr {
    Udp,
    Gre,
    Tcp,
}

// ---------------------------------------------------------------- TUN device
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: c_short,
    _pad: [u8; 22],
}

extern "C" {
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
}

fn open_tun(name: &str) -> std::io::Result<File> {
    let f = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut ifr = IfReq { name: [0; 16], flags: 0x0001 | 0x1000, _pad: [0; 22] }; // IFF_TUN | IFF_NO_PI
    let nb = name.as_bytes();
    if nb.len() >= 16 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "interface name too long"));
    }
    ifr.name[..nb.len()].copy_from_slice(nb);
    // TUNSETIFF = 0x400454ca
    let r = unsafe { ioctl(f.as_raw_fd(), 0x400454ca as c_ulong, &mut ifr as *mut IfReq) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(f)
}

fn run(cmd: &str, args: &[&str]) {
    match Command::new(cmd).args(args).status() {
        Ok(s) if s.success() => {}
        Ok(s) => eprintln!("warning: `{} {}` exited with {}", cmd, args.join(" "), s),
        Err(e) => eprintln!("warning: cannot run `{}`: {}", cmd, e),
    }
}


// ---------------------------------------------------------------- transports
extern "C" {
    fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    fn sendto(fd: c_int, buf: *const c_void, len: usize, flags: c_int, addr: *const c_void, alen: u32) -> isize;
    fn recvfrom(fd: c_int, buf: *mut c_void, len: usize, flags: c_int, addr: *mut c_void, alen: *mut u32) -> isize;
    #[link_name = "send"]
    fn c_send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
}

/// Builds a Linux sockaddr_in / sockaddr_in6 in a byte buffer: (bytes, length)
fn sockaddr(ip: IpAddr, port: u16) -> ([u8; 28], u32) {
    let mut b = [0u8; 28];
    match ip {
        IpAddr::V4(a) => {
            b[0..2].copy_from_slice(&2u16.to_ne_bytes());
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[4..8].copy_from_slice(&a.octets());
            (b, 16)
        }
        IpAddr::V6(a) => {
            b[0..2].copy_from_slice(&10u16.to_ne_bytes());
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[8..24].copy_from_slice(&a.octets());
            (b, 28)
        }
    }
}

/// Big socket buffers: TCP traffic arrives in bursts and the default (~208 KB) overflows silently.
/// Returns the effective (rcv, snd) sizes in bytes.
fn set_bufs(fd: c_int, bytes: i32) -> (i32, i32) {
    unsafe {
        let v = bytes;
        let p = &v as *const i32 as *const c_void;
        // SO_RCVBUFFORCE / SO_SNDBUFFORCE ignore net.core.rmem_max (needs CAP_NET_ADMIN), else plain SO_*BUF
        if setsockopt(fd, 1, 33, p, 4) < 0 {
            setsockopt(fd, 1, 8, p, 4);
        }
        if setsockopt(fd, 1, 32, p, 4) < 0 {
            setsockopt(fd, 1, 7, p, 4);
        }
        let (mut r, mut w, mut l) = (0i32, 0i32, 4u32);
        getsockopt(fd, 1, 8, &mut r as *mut i32 as *mut c_void, &mut l);
        l = 4;
        getsockopt(fd, 1, 7, &mut w as *mut i32 as *mut c_void, &mut l);
        (r, w)
    }
}

fn last_err() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// TCP client connect that is bound to a chosen local address.
fn tcp_connect(local: IpAddr, peer: SocketAddr) -> std::io::Result<TcpStream> {
    let fd = unsafe { socket(if peer.is_ipv6() { 10 } else { 2 }, 1, 0) }; // SOCK_STREAM
    if fd < 0 {
        return Err(last_err());
    }
    let f = unsafe { File::from_raw_fd(fd) }; // closes the fd on early return
    let tv: [i64; 2] = [3, 0]; // SO_SNDTIMEO = 3s bounds connect()
    unsafe { setsockopt(fd, 1, 21, tv.as_ptr() as *const c_void, 16) };
    let (l, ll) = sockaddr(local, 0);
    if unsafe { bind(fd, l.as_ptr() as *const c_void, ll) } < 0 {
        return Err(last_err());
    }
    let (p, pl) = sockaddr(peer.ip(), peer.port());
    if unsafe { connect(fd, p.as_ptr() as *const c_void, pl) } < 0 {
        return Err(last_err());
    }
    Ok(unsafe { TcpStream::from_raw_fd(f.into_raw_fd()) })
}

struct TcpState {
    stream: Option<Arc<TcpStream>>,
    pending: Vec<u8>, // framed bytes not yet accepted by the kernel
}

struct TcpLink {
    st: Mutex<TcpState>,
    peer: SocketAddr,
}

impl TcpLink {
    fn install(&self, s: TcpStream) {
        let _ = s.set_nodelay(true);
        let mut st = self.st.lock().unwrap();
        if let Some(old) = st.stream.replace(Arc::new(s)) {
            let _ = old.shutdown(std::net::Shutdown::Both);
        }
        st.pending.clear();
    }

    fn connected(&self) -> bool {
        self.st.lock().unwrap().stream.is_some()
    }

    fn drop_stream(&self, s: &Arc<TcpStream>) {
        let mut st = self.st.lock().unwrap();
        if st.stream.as_ref().map_or(false, |c| Arc::ptr_eq(c, s)) {
            st.stream = None;
            st.pending.clear();
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    /// Never blocks: a stuck path must not stall the other paths.
    fn send(&self, data: &[u8]) -> bool {
        let mut st = self.st.lock().unwrap();
        let (fd, sref) = match &st.stream {
            Some(s) => (s.as_raw_fd(), s.clone()),
            None => return false,
        };
        if st.pending.len() > (1 << 20) {
            // path is stuck: reset it, the connector re-establishes the connection
            st.stream = None;
            st.pending.clear();
            let _ = sref.shutdown(std::net::Shutdown::Both);
            return false;
        }
        st.pending.extend_from_slice(&(data.len() as u16).to_be_bytes());
        st.pending.extend_from_slice(data);
        let mut off = 0;
        while off < st.pending.len() {
            // MSG_DONTWAIT | MSG_NOSIGNAL
            let n = unsafe { c_send(fd, st.pending[off..].as_ptr() as *const c_void, st.pending.len() - off, 0x40 | 0x4000) };
            if n <= 0 {
                break;
            }
            off += n as usize;
        }
        st.pending.drain(..off);
        true
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<Option<(usize, usize, SocketAddr)>> {
        let s = self.st.lock().unwrap().stream.clone();
        let s = match s {
            Some(s) => s,
            None => {
                thread::sleep(Duration::from_millis(50));
                return Ok(None);
            }
        };
        fn read_frame(mut r: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut lb = [0u8; 2];
            r.read_exact(&mut lb)?;
            let n = u16::from_be_bytes(lb) as usize;
            if n < HDR || GRE_LEN + n > buf.len() {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame"));
            }
            r.read_exact(&mut buf[GRE_LEN..GRE_LEN + n])?;
            Ok(n)
        }
        match read_frame(&s, buf) {
            Ok(n) => Ok(Some((GRE_LEN, GRE_LEN + n, self.peer))),
            Err(e) => {
                eprintln!("[tcp] connection with {} lost: {}", self.peer.ip(), e);
                self.drop_stream(&s);
                Err(e)
            }
        }
    }
}

enum Link {
    Udp(UdpSocket),
    Raw { fd: c_int, v6: bool },
    Tcp(Arc<TcpLink>),
}

impl Link {
    fn open(tr: Tr, local: IpAddr, peer: SocketAddr, port: u16, bufs: i32) -> std::io::Result<Link> {
        match tr {
            Tr::Udp => {
                let s = UdpSocket::bind(SocketAddr::new(local, port))?;
                set_bufs(s.as_raw_fd(), bufs);
                Ok(Link::Udp(s))
            }
            Tr::Gre => {
                let v6 = local.is_ipv6();
                let fd = unsafe { socket(if v6 { 10 } else { 2 }, 3, 47) }; // SOCK_RAW, IPPROTO_GRE
                if fd < 0 {
                    return Err(last_err());
                }
                let (l, ll) = sockaddr(local, 0);
                if unsafe { bind(fd, l.as_ptr() as *const c_void, ll) } < 0 {
                    return Err(last_err());
                }
                set_bufs(fd, bufs);
                Ok(Link::Raw { fd, v6 })
            }
            Tr::Tcp => {
                let tl = Arc::new(TcpLink {
                    st: Mutex::new(TcpState { stream: None, pending: Vec::new() }),
                    peer,
                });
                // no configuration needed: the side with the smaller address listens
                if local < peer.ip() {
                    let l = TcpListener::bind(SocketAddr::new(local, port))?;
                    let t = tl.clone();
                    thread::spawn(move || {
                        for c in l.incoming() {
                            if let Ok(s) = c {
                                match s.peer_addr() {
                                    Ok(a) if a.ip() == peer.ip() => {
                                        eprintln!("[tcp] accepted {} -> {}", a, local);
                                        t.install(s);
                                    }
                                    Ok(a) => eprintln!("[tcp] rejected connection from {} (expected {})", a.ip(), peer.ip()),
                                    Err(_) => {}
                                }
                            }
                        }
                    });
                } else {
                    let t = tl.clone();
                    thread::spawn(move || {
                        let mut last_err = String::new();
                        loop {
                            if !t.connected() {
                                match tcp_connect(local, peer) {
                                    Ok(s) => {
                                        eprintln!("[tcp] connected {} -> {}", local, peer);
                                        last_err.clear();
                                        t.install(s);
                                    }
                                    Err(e) => {
                                        let m = e.to_string();
                                        if m != last_err {
                                            eprintln!("[tcp] connect {} -> {} failed: {}", local, peer, m);
                                            last_err = m;
                                        }
                                    }
                                }
                            }
                            thread::sleep(Duration::from_millis(500));
                        }
                    });
                }
                Ok(Link::Tcp(tl))
            }
        }
    }

    fn is_udp(&self) -> bool {
        matches!(self, Link::Udp(_))
    }

    /// Sends buf[start..end]. For GRE, buf[start-4..start] must hold a GRE header.
    fn send(&self, buf: &[u8], start: usize, end: usize, peer: SocketAddr) -> bool {
        match self {
            Link::Udp(s) => s.send_to(&buf[start..end], peer).is_ok(),
            Link::Tcp(t) => t.send(&buf[start..end]),
            Link::Raw { fd, .. } => {
                let data = &buf[start - GRE_LEN..end];
                let (sa, sl) = sockaddr(peer.ip(), 0);
                unsafe { sendto(*fd, data.as_ptr() as *const c_void, data.len(), 0, sa.as_ptr() as *const c_void, sl) >= 0 }
            }
        }
    }

    /// Returns Some((start, end, source)) with our packet at buf[start..end]; None = ignore.
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<Option<(usize, usize, SocketAddr)>> {
        match self {
            Link::Udp(s) => {
                let (n, src) = s.recv_from(buf)?;
                Ok(Some((0, n, src)))
            }
            Link::Tcp(t) => t.recv(buf),
            Link::Raw { fd, v6 } => {
                let mut ss = [0u8; 128];
                let mut sl: u32 = 128;
                let n = unsafe {
                    recvfrom(*fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0, ss.as_mut_ptr() as *mut c_void, &mut sl)
                };
                if n < 0 {
                    return Err(last_err());
                }
                let n = n as usize;
                let (gre_at, ip) = if !*v6 {
                    // IPv4 raw sockets deliver the IP header too
                    if n < 24 || buf[0] >> 4 != 4 || buf[9] != 47 {
                        return Ok(None);
                    }
                    let ihl = ((buf[0] & 15) as usize) * 4;
                    if ihl < 20 {
                        return Ok(None);
                    }
                    (ihl, IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15])))
                } else {
                    // IPv6 raw sockets start at the GRE header; the source is in the sockaddr_in6
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&ss[8..24]);
                    (0, IpAddr::V6(Ipv6Addr::from(a)))
                };
                if n < gre_at + GRE_LEN {
                    return Ok(None);
                }
                if buf[gre_at] != 0
                    || buf[gre_at + 1] != 0
                    || u16::from_be_bytes([buf[gre_at + 2], buf[gre_at + 3]]) != GRE_PROTO
                {
                    return Ok(None); // not ours (e.g. an old GRE tunnel between the same hosts)
                }
                Ok(Some((gre_at + GRE_LEN, n, SocketAddr::new(ip, 0))))
            }
        }
    }
}

fn gre_hdr(buf: &mut [u8]) {
    buf[0] = 0;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&GRE_PROTO.to_be_bytes());
}

// ---------------------------------------------------------------- de-duplication
pub struct Dedup {
    started: bool,
    session: u32,
    highest: u64,
    bitmap: [u64; (WIN / 64) as usize],
}

impl Dedup {
    pub fn new() -> Self {
        Dedup { started: false, session: 0, highest: 0, bitmap: [0; (WIN / 64) as usize] }
    }

    #[inline]
    fn set(&mut self, s: u64) {
        let i = s % WIN;
        self.bitmap[(i / 64) as usize] |= 1 << (i % 64);
    }
    #[inline]
    fn clear(&mut self, s: u64) {
        let i = s % WIN;
        self.bitmap[(i / 64) as usize] &= !(1 << (i % 64));
    }
    #[inline]
    fn get(&self, s: u64) -> bool {
        let i = s % WIN;
        self.bitmap[(i / 64) as usize] & (1 << (i % 64)) != 0
    }

    /// Returns true if the packet is new and must be delivered.
    pub fn accept(&mut self, session: u32, seq: u64) -> bool {
        if !self.started || session != self.session {
            // first packet ever, or the peer restarted
            self.started = true;
            self.session = session;
            self.bitmap = [0; (WIN / 64) as usize];
            self.highest = seq;
            self.set(seq);
            return true;
        }
        if seq > self.highest {
            let gap = seq - self.highest;
            if gap >= WIN {
                self.bitmap = [0; (WIN / 64) as usize];
            } else {
                for s in self.highest + 1..=seq {
                    self.clear(s);
                }
            }
            self.highest = seq;
            self.set(seq);
            true
        } else {
            if self.highest - seq >= WIN || self.get(seq) {
                return false;
            }
            self.set(seq);
            true
        }
    }
}

// ---------------------------------------------------------------- reordering
/// Delivers packets in sequence order. A gap is skipped (packet declared lost) when the
/// packet behind it has waited `max_wait`, or when too many packets are buffered.
/// Also drops duplicates and packets that arrive after their gap was skipped.
pub struct Reorder {
    started: bool,
    session: u32,
    next: u64,
    buf: BTreeMap<u64, (Instant, Vec<u8>)>,
    max_wait: Duration,
    max_pkts: usize,
    pub skipped: u64, // sequence numbers declared lost (never arrived in time)
}

impl Reorder {
    pub fn new(max_wait: Duration, max_pkts: usize) -> Self {
        Reorder { started: false, session: 0, next: 0, buf: BTreeMap::new(), max_wait, max_pkts, skipped: 0 }
    }

    fn drain(&mut self, out: &mut dyn FnMut(&[u8])) {
        loop {
            let k = match self.buf.keys().next() {
                Some(k) => *k,
                None => break,
            };
            if k != self.next {
                break;
            }
            let (_, d) = self.buf.remove(&k).unwrap();
            out(&d);
            self.next += 1;
        }
    }

    /// Returns false for duplicates and too-late packets.
    pub fn push(&mut self, now: Instant, session: u32, seq: u64, data: &[u8], out: &mut dyn FnMut(&[u8])) -> bool {
        if !self.started || session != self.session || seq > self.next + (1 << 20) {
            // first packet, peer restart, or an absurd jump: resynchronise
            self.started = true;
            self.session = session;
            self.buf.clear();
            self.next = seq;
        }
        if seq < self.next {
            return false;
        }
        if seq == self.next {
            out(data);
            self.next += 1;
            self.drain(out);
            return true;
        }
        if self.buf.contains_key(&seq) {
            return false;
        }
        self.buf.insert(seq, (now, data.to_vec()));
        if self.buf.len() > self.max_pkts {
            let k = *self.buf.keys().next().unwrap();
            self.skipped += k - self.next;
            self.next = k;
            self.drain(out);
        }
        true
    }

    /// Call every few milliseconds: skips gaps that have waited long enough.
    pub fn expire(&mut self, now: Instant, out: &mut dyn FnMut(&[u8])) {
        loop {
            let (k, t) = match self.buf.iter().next() {
                Some((k, (t, _))) => (*k, *t),
                None => break,
            };
            if now.duration_since(t) >= self.max_wait {
                self.skipped += k - self.next;
                self.next = k;
                self.drain(out);
            } else {
                break;
            }
        }
    }
}

/// Receive-side state: reorder buffer (default) or plain de-duplication (--reorder-ms 0).
pub struct Rx {
    dd: Dedup,
    ro: Reorder,
    use_ro: bool,
}

impl Rx {
    pub fn new(wait_ms: u64, max_pkts: usize) -> Self {
        Rx { dd: Dedup::new(), ro: Reorder::new(Duration::from_millis(wait_ms), max_pkts), use_ro: wait_ms > 0 }
    }
    pub fn push(&mut self, now: Instant, session: u32, seq: u64, data: &[u8], out: &mut dyn FnMut(&[u8])) -> bool {
        if self.use_ro {
            self.ro.push(now, session, seq, data, out)
        } else if self.dd.accept(session, seq) {
            out(data);
            true
        } else {
            false
        }
    }
    pub fn skipped(&self) -> u64 {
        self.ro.skipped
    }
    pub fn expire(&mut self, now: Instant, out: &mut dyn FnMut(&[u8])) {
        if self.use_ro {
            self.ro.expire(now, out);
        }
    }
}

fn deliver(rx: &Mutex<Rx>, sh: &Shared, tun: &File, session: u32, seq: u64, data: &[u8]) {
    let mut tw: &File = tun;
    let fresh = rx.lock().unwrap().push(Instant::now(), session, seq, data, &mut |p| {
        sh.rx.fetch_add(1, Relaxed);
        let _ = tw.write(p);
    });
    if !fresh {
        sh.dups.fetch_add(1, Relaxed);
    }
}

// ---------------------------------------------------------------- shared state
struct Shared {
    mode: AtomicU8,
    names: Vec<String>,
    tcp: Vec<bool>,
    up: Vec<AtomicBool>,
    loss_pm: Vec<AtomicU32>, // loss in per-mille, measured round-trip with probes
    replied: Vec<Vec<AtomicBool>>,
    tx: AtomicU64,
    rx: AtomicU64,
    dups: AtomicU64,
    epoch: Instant,
    sent_us: Vec<Vec<AtomicU64>>,
    rtt_us: Vec<AtomicU32>, // smoothed probe round-trip time
    txerr_p: Vec<AtomicU64>, // failed sends per path (local errors, dropped on stuck TCP)
    tx_p: Vec<AtomicU64>,   // data packets sent per path
    rx_p: Vec<AtomicU64>,   // data packets received per path
}

struct Cfg {
    name: String,
    addr: String,
    mtu: u32,
    local4: IpAddr,
    local6: IpAddr,
    peer4: IpAddr,
    peer6: IpAddr,
    port: u16,
    paths: Vec<(usize, Tr, String)>, // (0 = IPv4 addresses, 1 = IPv6 addresses), transport, name
    copies: usize,
    hi_pm: u32,
    lo_pm: u32,
    interval_ms: u64,
    window: usize,
    grace: u64,
    hold_s: u64,
    down_after: u32,
    forced: Option<u8>,
    drop: [u32; 2],
    delay: [u64; 2],
    reorder_ms: u64,
    reorder_pkts: usize,
    probe_size: usize,
    maxlen: [usize; 2],
    sockbuf_mb: i32,
    txqueue: u32,
    flow_split: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: smartgre --addr 10.99.0.1/30 --local4 A --local6 B --peer4 C --peer6 D [options]
  --paths all        comma list of v4gre,v4udp,v4tcp,v6gre,v6udp,v6tcp (default: all six)
  --dup-copies 2     copies of each packet in DUP mode (number or 'all')
  --name sgre0       TUN interface name
  --mtu 1380         tunnel MTU
  --port 33675       port used by the UDP and TCP paths (GRE has no ports)
  --mode auto|split|dup   (default auto)
  --hi 5             enter DUP when loss >= hi percent
  --lo 2             leave DUP when loss <= lo percent ...
  --hold 10          ... for this many seconds
  --probe-ms 100     probe interval
  --window 50        probes used to compute loss
  --grace 3          intervals to wait for a probe reply
  --down-after 10    consecutive lost probes => path down
  --split packet|flow  packet: alternate packets over the paths (default). flow: one flow = one path
                     (no reordering, best for TCP/BBR; reorder buffer is off unless --reorder-ms is given)
  --sockbuf 8        socket buffer size in MB for UDP/GRE sockets (bursts of TCP traffic overflow small buffers)
  --txqueue 5000     TUN transmit queue length
  --reorder-ms 40    hold out-of-order packets up to this long (0 = off, only de-duplicate)
  --reorder-pkts 4096  max packets held by the reorder buffer
  --probe-size N     size of probe packets (default: mtu+16, the size of the biggest data packet,
                     so a path that silently drops big packets is detected and taken out)
  --drop4 0 --drop6 0  (testing) randomly drop N% of received packets per address family
  --delay4 0 --delay6 0  (testing) delay received data packets by N ms per address family
  --maxlen4 0 --maxlen6 0  (testing) drop received packets longer than N bytes per address family"
    );
    std::process::exit(2);
}

fn parse_paths(spec: &str) -> Vec<(usize, Tr, String)> {
    let list = if spec == "all" { "v4gre,v6udp,v4udp,v6gre,v4tcp,v6tcp" } else { spec };
    let mut out: Vec<(usize, Tr, String)> = Vec::new();
    for it in list.split(',') {
        let it = it.trim();
        if it.len() != 5 || !it.is_ascii() {
            usage();
        }
        let slot = match &it[..2] {
            "v4" => 0,
            "v6" => 1,
            _ => usage(),
        };
        let tr = match &it[2..] {
            "gre" => Tr::Gre,
            "udp" => Tr::Udp,
            "tcp" => Tr::Tcp,
            _ => usage(),
        };
        if out.iter().any(|(s, t, _)| *s == slot && *t == tr) {
            usage();
        }
        out.push((slot, tr, it.to_string()));
    }
    if out.is_empty() || out.len() > MAX_PATHS {
        usage();
    }
    out
}

fn parse() -> Cfg {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut m: HashMap<String, String> = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if !args[i].starts_with("--") || i + 1 >= args.len() {
            usage();
        }
        m.insert(args[i][2..].to_string(), args[i + 1].clone());
        i += 2;
    }
    let get = |k: &str| m.get(k).cloned();
    let req = |k: &str| get(k).unwrap_or_else(|| usage());
    let ip = |k: &str| req(k).parse::<IpAddr>().unwrap_or_else(|_| usage());
    let num = |k: &str, d: u64| get(k).map(|v| v.parse::<u64>().unwrap_or_else(|_| usage())).unwrap_or(d);
    let forced = match get("mode").as_deref() {
        None | Some("auto") => None,
        Some("split") => Some(MODE_SPLIT),
        Some("dup") => Some(MODE_DUP),
        _ => usage(),
    };
    let copies = match get("dup-copies").as_deref() {
        None => 2,
        Some("all") => usize::MAX,
        Some(v) => v.parse::<usize>().unwrap_or_else(|_| usage()).max(1),
    };
    let flow_split = match get("split").as_deref() {
        None | Some("packet") => false,
        Some("flow") => true,
        _ => usage(),
    };
    Cfg {
        name: get("name").unwrap_or_else(|| "sgre0".into()),
        addr: req("addr"),
        mtu: num("mtu", 1380) as u32,
        local4: ip("local4"),
        local6: ip("local6"),
        peer4: ip("peer4"),
        peer6: ip("peer6"),
        port: num("port", 33675) as u16,
        paths: parse_paths(&get("paths").unwrap_or_else(|| "all".into())),
        copies,
        hi_pm: (num("hi", 5) * 10) as u32,
        lo_pm: (num("lo", 2) * 10) as u32,
        interval_ms: num("probe-ms", 100).max(10),
        window: num("window", 50).clamp(10, RING as u64 - 8) as usize,
        grace: num("grace", 3).max(1),
        hold_s: num("hold", 10),
        down_after: num("down-after", 10) as u32,
        forced,
        drop: [num("drop4", 0) as u32, num("drop6", 0) as u32],
        delay: [num("delay4", 0), num("delay6", 0)],
        reorder_ms: num("reorder-ms", if flow_split { 0 } else { 40 }),
        reorder_pkts: num("reorder-pkts", 4096).max(64) as usize,
        probe_size: num("probe-size", num("mtu", 1380) + HDR as u64).clamp(HDR as u64, 9000) as usize,
        maxlen: [num("maxlen4", 0) as usize, num("maxlen6", 0) as usize],
        flow_split,
        sockbuf_mb: num("sockbuf", 8).clamp(1, 256) as i32,
        txqueue: num("txqueue", 5000).clamp(100, 100000) as u32,
    }
}

// ---------------------------------------------------------------- threads
fn put_hdr(buf: &mut [u8], ty: u8, path: u8, session: u32, seq: u64) {
    buf[0..2].copy_from_slice(&MAGIC.to_be_bytes());
    buf[2] = ty;
    buf[3] = path;
    buf[4..8].copy_from_slice(&session.to_be_bytes());
    buf[8..16].copy_from_slice(&seq.to_be_bytes());
}

fn fnv(h: &mut u64, b: &[u8]) {
    for x in b {
        *h ^= *x as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

/// Hash of the inner packet's flow (protocol, addresses, ports) so that one flow always
/// takes the same path (like ECMP): no reordering, no jitter between paths.
fn flow_hash(pkt: &[u8]) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    if !pkt.is_empty() {
        match pkt[0] >> 4 {
            4 if pkt.len() >= 20 => {
                let ihl = ((pkt[0] & 15) as usize) * 4;
                fnv(&mut h, &pkt[9..10]);
                fnv(&mut h, &pkt[12..20]);
                let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff; // MF or offset != 0
                if frag == 0 && (pkt[9] == 6 || pkt[9] == 17) && pkt.len() >= ihl + 4 {
                    fnv(&mut h, &pkt[ihl..ihl + 4]);
                }
            }
            6 if pkt.len() >= 40 => {
                fnv(&mut h, &pkt[6..7]);
                fnv(&mut h, &pkt[8..40]);
                if (pkt[6] == 6 || pkt[6] == 17) && pkt.len() >= 44 {
                    fnv(&mut h, &pkt[40..44]);
                }
            }
            _ => {}
        }
    }
    // avalanche finaliser (murmur3): flows that differ only in a few port bits must still spread evenly
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^= h >> 33;
    h as usize
}

/// TUN -> network
fn tx_loop(tun: Arc<File>, sh: Arc<Shared>, links: Vec<Arc<Link>>, peers: Vec<SocketAddr>, session: u32, copies: usize, flow_split: bool) {
    const O: usize = GRE_LEN; // our packet starts after the GRE header slot
    let n_paths = links.len();
    let mut buf = vec![0u8; O + HDR + 9216];
    gre_hdr(&mut buf);
    put_hdr(&mut buf[O..], T_DATA, 0, session, 0);
    let mut seq: u64 = 0;
    let mut t: &File = &tun;
    let mut ups = [0usize; MAX_PATHS];
    loop {
        let n = match t.read(&mut buf[O + HDR..]) {
            Ok(0) => continue,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("tun read error: {}", e);
                std::process::exit(1);
            }
        };
        seq += 1;
        buf[O + 8..O + 16].copy_from_slice(&seq.to_be_bytes());
        let end = O + HDR + n;
        sh.tx.fetch_add(1, Relaxed);

        // paths that are currently up (if none is, try all of them)
        let mut nu = 0;
        for p in 0..n_paths {
            if sh.up[p].load(Relaxed) {
                ups[nu] = p;
                nu += 1;
            }
        }
        if nu == 0 {
            for p in 0..n_paths {
                ups[p] = p;
            }
            nu = n_paths;
        }

        let start = if flow_split {
            let h = flow_hash(&buf[O + HDR..end]) % n_paths;
            // first live path at or after the flow's home path (other flows keep their path)
            ups[..nu].iter().position(|&x| x >= h).unwrap_or(0)
        } else {
            (seq as usize) % nu
        };
        let c = if sh.mode.load(Relaxed) == MODE_DUP { copies.min(nu) } else { 1 };
        for k in 0..c {
            let p = ups[(start + k) % nu];
            buf[O + 3] = p as u8;
            sh.tx_p[p].fetch_add(1, Relaxed);
            if !links[p].send(&buf, O, end, peers[p]) {
                sh.txerr_p[p].fetch_add(1, Relaxed);
            }
        }
    }
}

/// network -> TUN (one thread per path)
fn rx_loop(i: usize, tun: Arc<File>, sh: Arc<Shared>, link: Arc<Link>, peer: SocketAddr, rx: Arc<Mutex<Rx>>, drop_pct: u32, delay_ms: u64, maxlen: usize) {
    let mut buf = vec![0u8; 65536];
    let mut rng: u64 = 0x9E3779B97F4A7C15 ^ (i as u64 + 1);
    // optional artificial delay line, for testing reordering only
    let dtx = if delay_ms > 0 {
        let (tx, rcv) = mpsc::channel::<(Instant, u32, u64, Vec<u8>)>();
        let (t2, s2, r2) = (tun.clone(), sh.clone(), rx.clone());
        thread::spawn(move || {
            for (at, session, seq, data) in rcv {
                let now = Instant::now();
                if at > now {
                    thread::sleep(at - now);
                }
                deliver(&r2, &s2, &t2, session, seq, &data);
            }
        });
        Some(tx)
    } else {
        None
    };
    loop {
        let (s0, e0, src) = match link.recv(&mut buf) {
            Ok(Some(x)) => x,
            Ok(None) => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if src.ip() != peer.ip() || (link.is_udp() && src.port() != peer.port()) {
            continue;
        }
        if e0 < s0 + HDR || u16::from_be_bytes([buf[s0], buf[s0 + 1]]) != MAGIC {
            continue;
        }
        if maxlen > 0 && e0 - s0 > maxlen {
            continue; // simulated MTU black hole (testing only)
        }
        if drop_pct > 0 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            if (rng % 100) < drop_pct as u64 {
                continue; // simulated loss (testing only)
            }
        }
        let ty = buf[s0 + 2];
        let session = u32::from_be_bytes(buf[s0 + 4..s0 + 8].try_into().unwrap());
        let seq = u64::from_be_bytes(buf[s0 + 8..s0 + 16].try_into().unwrap());
        match ty {
            T_DATA => {
                if e0 == s0 + HDR {
                    continue;
                }
                sh.rx_p[i].fetch_add(1, Relaxed);
                match &dtx {
                    Some(tx) => {
                        let _ = tx.send((
                            Instant::now() + Duration::from_millis(delay_ms),
                            session,
                            seq,
                            buf[s0 + HDR..e0].to_vec(),
                        ));
                    }
                    None => deliver(&rx, &sh, &tun, session, seq, &buf[s0 + HDR..e0]),
                }
            }
            T_PROBE => {
                buf[s0 + 2] = T_REPLY;
                link.send(&buf, s0, e0, peer);
            }
            T_REPLY => {
                let idx = (seq as usize) % RING;
                let sent = sh.sent_us[i][idx].load(Relaxed);
                let now = sh.epoch.elapsed().as_micros() as u64;
                if sent > 0 && now >= sent {
                    let rtt = (now - sent).min(60_000_000) as u32;
                    let old = sh.rtt_us[i].load(Relaxed);
                    sh.rtt_us[i].store(if old == 0 { rtt } else { old / 8 * 7 + rtt / 8 }, Relaxed);
                }
                sh.replied[i][idx].store(true, Relaxed);
            }
            _ => {}
        }
    }
}

struct ProbeCfg {
    probe_len: usize,
    window: usize,
    grace: u64,
    interval_ms: u64,
    hold_s: u64,
    hi_pm: u32,
    lo_pm: u32,
    down_after: u32,
    forced: Option<u8>,
}

/// Sends probes, measures loss per path, decides SPLIT / DUP.
fn path_summary(sh: &Shared) -> String {
    (0..sh.names.len())
        .map(|i| format!("{} {:.0}%{}", sh.names[i], sh.loss_pm[i].load(Relaxed) as f64 / 10.0, if sh.up[i].load(Relaxed) { "" } else { " DOWN" }))
        .collect::<Vec<_>>()
        .join(", ")
}

fn probe_loop(cfg: ProbeCfg, sh: Arc<Shared>, links: Vec<Arc<Link>>, peers: Vec<SocketAddr>, session: u32, rx: Arc<Mutex<Rx>>) {
    let np = links.len();
    let w = cfg.window;
    let mut pid = vec![0u64; np];
    let mut ring: Vec<Vec<bool>> = vec![vec![false; w]; np]; // true = lost
    let mut consec = vec![0u32; np];
    let mut calm_ticks: u64 = 0;
    let hold_ticks = cfg.hold_s * 1000 / cfg.interval_ms;
    let stats_every = (10_000 / cfg.interval_ms).max(1);
    let mut tick: u64 = 0;
    let plen = cfg.probe_len;
    let mut hdr = vec![0u8; GRE_LEN + plen]; // padded to the size of a full data packet
    gre_hdr(&mut hdr);

    loop {
        thread::sleep(Duration::from_millis(cfg.interval_ms));
        tick += 1;
        for i in 0..np {
            pid[i] += 1;
            let n = pid[i];
            sh.replied[i][(n as usize) % RING].store(false, Relaxed);
            sh.sent_us[i][(n as usize) % RING].store(sh.epoch.elapsed().as_micros() as u64 + 1, Relaxed);
            put_hdr(&mut hdr[GRE_LEN..], T_PROBE, i as u8, session, n);
            links[i].send(&hdr, GRE_LEN, GRE_LEN + plen, peers[i]);

            if n > cfg.grace {
                let t = n - cfg.grace;
                let got = sh.replied[i][(t as usize) % RING].load(Relaxed);
                ring[i][(t as usize) % w] = !got;
                if got {
                    consec[i] = 0;
                } else {
                    consec[i] += 1;
                }
            }
            let lost = ring[i].iter().filter(|b| **b).count() as u32;
            sh.loss_pm[i].store(lost * 1000 / w as u32, Relaxed);
            sh.up[i].store(consec[i] < cfg.down_after, Relaxed);
        }

        // Network loss = worst loss among live UDP/GRE paths. TCP paths hide loss by
        // retransmitting, so they only count when nothing else is alive.
        let (mut l_dgram, mut l_tcp, mut any_dgram, mut any_tcp) = (0u32, 0u32, false, false);
        for i in 0..np {
            if !sh.up[i].load(Relaxed) {
                continue;
            }
            let l = sh.loss_pm[i].load(Relaxed);
            if sh.tcp[i] {
                any_tcp = true;
                l_tcp = l_tcp.max(l);
            } else {
                any_dgram = true;
                l_dgram = l_dgram.max(l);
            }
        }
        let loss = if any_dgram {
            l_dgram
        } else if any_tcp {
            l_tcp
        } else {
            1000
        };

        if let Some(m) = cfg.forced {
            sh.mode.store(m, Relaxed);
        } else if sh.mode.load(Relaxed) == MODE_SPLIT {
            if loss >= cfg.hi_pm {
                sh.mode.store(MODE_DUP, Relaxed);
                calm_ticks = 0;
                eprintln!("[mode] loss {:.1}% ({}) -> DUPLICATE", loss as f64 / 10.0, path_summary(&sh));
            }
        } else if loss <= cfg.lo_pm {
            calm_ticks += 1;
            if calm_ticks >= hold_ticks {
                sh.mode.store(MODE_SPLIT, Relaxed);
                eprintln!("[mode] loss {:.1}% ({}) -> SPLIT", loss as f64 / 10.0, path_summary(&sh));
            }
        } else {
            calm_ticks = 0;
        }

        if tick % stats_every == 0 {
            let mut line = format!("[stat] mode={}", if sh.mode.load(Relaxed) == MODE_DUP { "DUP  " } else { "SPLIT" });
            for i in 0..np {
                line += &format!(
                    " | {} {:.0}% {:.0}ms tx={} rx={}{}{}",
                    sh.names[i],
                    sh.loss_pm[i].load(Relaxed) as f64 / 10.0,
                    sh.rtt_us[i].load(Relaxed) as f64 / 1000.0,
                    sh.tx_p[i].load(Relaxed),
                    sh.rx_p[i].load(Relaxed),
                    { let e = sh.txerr_p[i].load(Relaxed); if e > 0 { format!(" txerr={}", e) } else { String::new() } },
                    if sh.up[i].load(Relaxed) { "" } else { " DOWN" }
                );
            }
            let skipped = rx.lock().unwrap().skipped();
            line += &format!(
                " || tx={} delivered={} dup_dropped={} lost_after_reorder={}",
                sh.tx.load(Relaxed),
                sh.rx.load(Relaxed),
                sh.dups.load(Relaxed),
                skipped
            );
            eprintln!("{}", line);
        }
    }
}

fn main() {
    let cfg = parse();
    let session = {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
        ((n ^ (n >> 32) ^ std::process::id() as u64) as u32).max(1)
    };

    let tun = Arc::new(open_tun(&cfg.name).unwrap_or_else(|e| {
        eprintln!("cannot open TUN (run as root?): {}", e);
        std::process::exit(1)
    }));
    run("ip", &["addr", "add", &cfg.addr, "dev", &cfg.name]);
    run("ip", &["link", "set", "dev", &cfg.name, "mtu", &cfg.mtu.to_string(), "txqueuelen", &cfg.txqueue.to_string(), "up"]);

    let mut links: Vec<Arc<Link>> = Vec::new();
    let mut peers: Vec<SocketAddr> = Vec::new();
    let mut slots: Vec<usize> = Vec::new();
    for (slot, tr, name) in &cfg.paths {
        let (l, p) = if *slot == 0 { (cfg.local4, cfg.peer4) } else { (cfg.local6, cfg.peer6) };
        let peer = SocketAddr::new(p, cfg.port);
        let link = Link::open(*tr, l, peer, cfg.port, cfg.sockbuf_mb * 1024 * 1024).unwrap_or_else(|e| {
            eprintln!("cannot open path {} ({} -> {}): {} (GRE needs root/CAP_NET_RAW)", name, l, p, e);
            std::process::exit(1)
        });
        match &link {
            Link::Udp(s) => {
                let (r, w) = set_bufs(s.as_raw_fd(), cfg.sockbuf_mb * 1024 * 1024);
                eprintln!("[sock] {} rcvbuf={}KB sndbuf={}KB", name, r / 1024, w / 1024);
            }
            Link::Raw { fd, .. } => {
                let (r, w) = set_bufs(*fd, cfg.sockbuf_mb * 1024 * 1024);
                eprintln!("[sock] {} rcvbuf={}KB sndbuf={}KB", name, r / 1024, w / 1024);
            }
            Link::Tcp(_) => {}
        }
        links.push(Arc::new(link));
        peers.push(peer);
        slots.push(*slot);
    }
    let np = links.len();

    let mk = || (0..RING).map(|_| AtomicBool::new(false)).collect::<Vec<_>>();
    let sh = Arc::new(Shared {
        mode: AtomicU8::new(cfg.forced.unwrap_or(MODE_SPLIT)),
        names: cfg.paths.iter().map(|p| p.2.clone()).collect(),
        tcp: cfg.paths.iter().map(|p| p.1 == Tr::Tcp).collect(),
        up: (0..np).map(|_| AtomicBool::new(true)).collect(),
        loss_pm: (0..np).map(|_| AtomicU32::new(0)).collect(),
        replied: (0..np).map(|_| mk()).collect(),
        tx: AtomicU64::new(0),
        rx: AtomicU64::new(0),
        dups: AtomicU64::new(0),
        epoch: Instant::now(),
        sent_us: (0..np).map(|_| (0..RING).map(|_| AtomicU64::new(0)).collect()).collect(),
        rtt_us: (0..np).map(|_| AtomicU32::new(0)).collect(),
        txerr_p: (0..np).map(|_| AtomicU64::new(0)).collect(),
        tx_p: (0..np).map(|_| AtomicU64::new(0)).collect(),
        rx_p: (0..np).map(|_| AtomicU64::new(0)).collect(),
    });
    let rx = Arc::new(Mutex::new(Rx::new(cfg.reorder_ms, cfg.reorder_pkts)));

    eprintln!(
        "smartgre up: if={} addr={} mtu={} port={} split={} reorder={}ms probe={}B paths=[{}] v4 {}->{} v6 {}->{}",
        cfg.name, cfg.addr, cfg.mtu, cfg.port, if cfg.flow_split { "flow" } else { "packet" }, cfg.reorder_ms, cfg.probe_size,
        sh.names.join(","), cfg.local4, cfg.peer4, cfg.local6, cfg.peer6
    );

    for i in 0..np {
        let (t, s, k, d) = (tun.clone(), sh.clone(), links[i].clone(), rx.clone());
        let p = peers[i];
        let dp = cfg.drop[slots[i]];
        let dl = cfg.delay[slots[i]];
        let ml = cfg.maxlen[slots[i]];
        thread::spawn(move || rx_loop(i, t, s, k, p, d, dp, dl, ml));
    }
    if cfg.reorder_ms > 0 {
        let (t, s, r) = (tun.clone(), sh.clone(), rx.clone());
        thread::spawn(move || {
            let mut tw: &File = &t;
            loop {
                thread::sleep(Duration::from_millis(2));
                r.lock().unwrap().expire(Instant::now(), &mut |p| {
                    s.rx.fetch_add(1, Relaxed);
                    let _ = tw.write(p);
                });
            }
        });
    }
    {
        let pc = ProbeCfg {
            probe_len: cfg.probe_size,
            window: cfg.window,
            grace: cfg.grace,
            interval_ms: cfg.interval_ms,
            hold_s: cfg.hold_s,
            hi_pm: cfg.hi_pm,
            lo_pm: cfg.lo_pm,
            down_after: cfg.down_after,
            forced: cfg.forced,
        };
        let (s, k, p) = (sh.clone(), links.clone(), peers.clone());
        let r2 = rx.clone();
        thread::spawn(move || probe_loop(pc, s, k, p, session, r2));
    }
    tx_loop(tun, sh, links, peers, session, cfg.copies, cfg.flow_split);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_and_duplicates() {
        let mut d = Dedup::new();
        for s in 1..=100u64 {
            assert!(d.accept(7, s));
            assert!(!d.accept(7, s), "duplicate {} must be dropped", s);
        }
    }

    #[test]
    fn reorder_is_accepted_once() {
        let mut d = Dedup::new();
        assert!(d.accept(7, 10));
        assert!(d.accept(7, 12));
        assert!(d.accept(7, 11));
        assert!(!d.accept(7, 11));
        assert!(!d.accept(7, 12));
    }

    #[test]
    fn too_old_is_dropped() {
        let mut d = Dedup::new();
        assert!(d.accept(7, 1));
        assert!(d.accept(7, 1 + WIN + 5));
        assert!(!d.accept(7, 2));
    }

    #[test]
    fn big_gap_clears_window() {
        let mut d = Dedup::new();
        for s in 1..=50 {
            assert!(d.accept(7, s));
        }
        assert!(d.accept(7, 50 + 3 * WIN));
        assert!(d.accept(7, 50 + 3 * WIN - 1));
    }

    fn feed(r: &mut Reorder, t: Instant, seq: u64, got: &mut Vec<u64>) -> bool {
        r.push(t, 7, seq, &seq.to_be_bytes(), &mut |p| got.push(u64::from_be_bytes(p.try_into().unwrap())))
    }

    #[test]
    fn reorder_puts_packets_in_order() {
        let mut r = Reorder::new(Duration::from_millis(40), 4096);
        let (t, mut got) = (Instant::now(), Vec::new());
        for s in [1u64, 3, 2, 5, 4, 6] {
            assert!(feed(&mut r, t, s, &mut got));
        }
        assert_eq!(got, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn reorder_drops_duplicates_and_late() {
        let mut r = Reorder::new(Duration::from_millis(40), 4096);
        let (t, mut got) = (Instant::now(), Vec::new());
        assert!(feed(&mut r, t, 1, &mut got));
        assert!(!feed(&mut r, t, 1, &mut got)); // duplicate of delivered
        assert!(feed(&mut r, t, 3, &mut got));
        assert!(!feed(&mut r, t, 3, &mut got)); // duplicate of buffered
        r.expire(t + Duration::from_millis(50), &mut |p| got.push(u64::from_be_bytes(p.try_into().unwrap())));
        assert_eq!(got, vec![1, 3]);
        assert!(!feed(&mut r, t, 2, &mut got)); // arrives after its gap was skipped
    }

    #[test]
    fn reorder_skips_lost_packet_after_timeout() {
        let mut r = Reorder::new(Duration::from_millis(40), 4096);
        let (t, mut got) = (Instant::now(), Vec::new());
        for s in [1u64, 3, 4, 5] {
            feed(&mut r, t, s, &mut got);
        }
        assert_eq!(got, vec![1]); // 2 is missing: 3,4,5 wait
        r.expire(t + Duration::from_millis(10), &mut |p| got.push(u64::from_be_bytes(p.try_into().unwrap())));
        assert_eq!(got, vec![1]); // still waiting
        r.expire(t + Duration::from_millis(41), &mut |p| got.push(u64::from_be_bytes(p.try_into().unwrap())));
        assert_eq!(got, vec![1, 3, 4, 5]);
    }

    #[test]
    fn reorder_overflow_and_restart() {
        let mut r = Reorder::new(Duration::from_secs(10), 4);
        let (t, mut got) = (Instant::now(), Vec::new());
        feed(&mut r, t, 1, &mut got);
        for s in 3..=7u64 {
            feed(&mut r, t, s, &mut got); // 5 buffered > 4: forced flush
        }
        assert_eq!(got, vec![1, 3, 4, 5, 6, 7]);
        let mut got2 = Vec::new();
        assert!(r.push(t, 8, 1, &1u64.to_be_bytes(), &mut |p| got2.push(u64::from_be_bytes(p.try_into().unwrap()))));
        assert_eq!(got2, vec![1]); // new session id resets the sequence
    }

    fn tcp_pkt(sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x45;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 99, 0, 1]);
        p[16..20].copy_from_slice(&[10, 99, 0, 2]);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    #[test]
    fn flow_hash_is_stable_and_spreads() {
        assert_eq!(flow_hash(&tcp_pkt(40000, 443)), flow_hash(&tcp_pkt(40000, 443)));
        for n in [2usize, 3, 4, 6] {
            let mut count = vec![0u32; n];
            for sport in 40000..41200u16 {
                count[flow_hash(&tcp_pkt(sport, 443)) % n] += 1; // sequential ports, like iperf -P / browsers
            }
            let min = *count.iter().min().unwrap() as f64 / 1200.0;
            assert!(min > 0.6 / n as f64, "n={} counts={:?}", n, count);
        }
    }

    #[test]
    fn peer_restart_resets() {
        let mut d = Dedup::new();
        assert!(d.accept(7, 5000));
        assert!(d.accept(8, 1)); // new session id
        assert!(!d.accept(8, 1));
    }
}
