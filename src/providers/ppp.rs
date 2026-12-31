use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rand::Rng;

pub const PPP_IP: u16 = 0x0021;
pub const PPP_IPV6: u16 = 0x0057;
pub const PPP_LCP: u16 = 0xc021;
pub const PPP_IPCP: u16 = 0x8021;
pub const PPP_IPV6CP: u16 = 0x8057;
pub const PPP_CCP: u16 = 0x80fd;

// Control packet codes (RFC 1661 / RFC 1332)
const CODE_CONF_REQ: u8 = 1;
const CODE_CONF_ACK: u8 = 2;
const CODE_CONF_NAK: u8 = 3;
const CODE_CONF_REJ: u8 = 4;
const CODE_TERM_REQ: u8 = 5;
const CODE_TERM_ACK: u8 = 6;
const CODE_CODE_REJ: u8 = 7;
const CODE_PROTO_REJ: u8 = 8;
const CODE_ECHO_REQ: u8 = 9;
const CODE_ECHO_REP: u8 = 10;

// LCP options
const LCP_OPT_MRU: u8 = 1;
const LCP_OPT_ACCM: u8 = 2;
const LCP_OPT_MAGIC: u8 = 5;

// IPCP options
const IPCP_OPT_IP_ADDR: u8 = 3;
const IPCP_OPT_DNS1: u8 = 129;
const IPCP_OPT_DNS2: u8 = 131;

const MAX_NEGOTIATION_RETRIES: u8 = 10;
const MAX_ECHO_PAYLOAD: usize = 1500;

#[derive(Debug, Clone)]
pub struct PppConfig {
    pub mru: u16,
    pub initial_ip: Option<Ipv4Addr>,
    pub initial_dns1: Option<Ipv4Addr>,
    pub initial_dns2: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppParams {
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub mtu: u16,
    pub dns_servers: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PppOutcome {
    None,
    Send(Vec<Vec<u8>>),
    Up {
        frames: Vec<Vec<u8>>,
        params: PppParams,
    },
    Terminate {
        frames: Vec<Vec<u8>>,
    },
    IpPacket(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Lcp,
    Ipcp,
    Up,
    Terminated,
}

#[derive(Debug)]
pub struct PppEngine {
    phase: Phase,
    // LCP state
    lcp_id: u8,
    lcp_self_acked: bool,
    lcp_peer_acked: bool,
    lcp_send_mru: bool,
    lcp_send_magic: bool,
    mru: u16,
    peer_mru: u16,
    magic: u32,
    peer_magic: Option<u32>,
    lcp_retries: u8,
    // IPCP state
    ipcp_id: u8,
    ipcp_self_acked: bool,
    ipcp_peer_acked: bool,
    ipcp_send_ip: bool,
    ipcp_send_dns1: bool,
    ipcp_send_dns2: bool,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    dns1: Ipv4Addr,
    dns2: Ipv4Addr,
    ipcp_retries: u8,
    // Keepalive / final params
    echo_id: u8,
    outstanding_echoes: u32,
    params: Option<PppParams>,
}

fn next_nonzero_magic(cur: u32, avoid: u32) -> u32 {
    let mut m = cur.wrapping_add(0x1357_2468);
    for _ in 0..4 {
        if m != 0 && m != avoid {
            return m;
        }
        m = m.wrapping_add(1);
    }
    if avoid == 1 {
        2
    } else {
        1
    }
}

impl PppEngine {
    pub fn new(cfg: PppConfig) -> Self {
        let mut rng = rand::thread_rng();
        let mut magic: u32 = rng.gen();
        if magic == 0 {
            magic = 0x5650_4e4d;
        }
        Self {
            phase: Phase::Lcp,
            lcp_id: 1,
            lcp_self_acked: false,
            lcp_peer_acked: false,
            lcp_send_mru: true,
            lcp_send_magic: true,
            mru: cfg.mru,
            peer_mru: cfg.mru,
            magic,
            peer_magic: None,
            lcp_retries: 0,
            ipcp_id: 1,
            ipcp_self_acked: false,
            ipcp_peer_acked: false,
            ipcp_send_ip: true,
            ipcp_send_dns1: true,
            ipcp_send_dns2: true,
            local_ip: cfg.initial_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            peer_ip: Ipv4Addr::UNSPECIFIED,
            dns1: cfg.initial_dns1.unwrap_or(Ipv4Addr::UNSPECIFIED),
            dns2: cfg.initial_dns2.unwrap_or(Ipv4Addr::UNSPECIFIED),
            ipcp_retries: 0,
            echo_id: 1,
            outstanding_echoes: 0,
            params: None,
        }
    }

    pub fn params(&self) -> Option<&PppParams> {
        self.params.as_ref()
    }

    pub fn is_up(&self) -> bool {
        self.phase == Phase::Up
    }

    pub fn start(&mut self) -> Vec<Vec<u8>> {
        self.phase = Phase::Lcp;
        self.lcp_retries = 0;
        vec![self.build_lcp_conf_req()]
    }

    pub fn next_retransmit_frames(&mut self) -> Result<Vec<Vec<u8>>> {
        match self.phase {
            Phase::Lcp => {
                if self.lcp_self_acked {
                    return Ok(Vec::new());
                }
                if self.lcp_retries >= MAX_NEGOTIATION_RETRIES {
                    bail!("LCP negotiation failed after {MAX_NEGOTIATION_RETRIES} retries");
                }
                self.lcp_retries += 1;
                Ok(vec![self.build_lcp_conf_req()])
            }
            Phase::Ipcp => {
                if self.ipcp_self_acked {
                    return Ok(Vec::new());
                }
                if self.ipcp_retries >= MAX_NEGOTIATION_RETRIES {
                    bail!("IPCP negotiation failed after {MAX_NEGOTIATION_RETRIES} retries");
                }
                self.ipcp_retries += 1;
                Ok(vec![self.build_ipcp_conf_req()])
            }
            Phase::Up | Phase::Terminated => Ok(Vec::new()),
        }
    }

    pub fn build_echo_request(&mut self) -> Vec<u8> {
        self.echo_id = self.echo_id.wrapping_add(1);
        self.outstanding_echoes = self.outstanding_echoes.saturating_add(1);
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&self.magic.to_be_bytes());
        payload.extend_from_slice(b"RVPN");
        encode_ppp_control(PPP_LCP, CODE_ECHO_REQ, self.echo_id, &payload)
    }

    pub fn outstanding_echoes(&self) -> u32 {
        self.outstanding_echoes
    }

    pub fn build_terminate_request(&mut self) -> Vec<u8> {
        self.phase = Phase::Terminated;
        self.lcp_id = self.lcp_id.wrapping_add(1);
        encode_ppp_control(
            PPP_LCP,
            CODE_TERM_REQ,
            self.lcp_id,
            b"rusty-vpnclient shutdown",
        )
    }

    pub fn encode_ip_packet(pkt: &[u8]) -> Vec<u8> {
        encode_ppp_frame(PPP_IP, pkt)
    }

    pub fn encode_ip_packet_into(pkt: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(2 + pkt.len());
        out.extend_from_slice(&PPP_IP.to_be_bytes());
        out.extend_from_slice(pkt);
    }

    /// Zero-allocation fast path for `PPP_IP` frames once LCP/IPCP have reached `Phase::Up`.
    pub fn try_copy_ip_fast(&self, frame: &[u8], out: &mut Vec<u8>) -> bool {
        if self.phase != Phase::Up {
            return false;
        }
        let Some((proto, body)) = decode_ppp_frame(frame) else {
            return false;
        };
        if proto != PPP_IP {
            return false;
        }
        out.clear();
        out.extend_from_slice(body);
        true
    }

    pub fn handle_frame(&mut self, frame: &[u8]) -> Result<PppOutcome> {
        if self.phase == Phase::Terminated {
            return Ok(PppOutcome::None);
        }
        let (proto, body) = match decode_ppp_frame(frame) {
            Some(v) => v,
            None => return Ok(PppOutcome::None),
        };

        match proto {
            PPP_IP => {
                if self.phase == Phase::Up {
                    Ok(PppOutcome::IpPacket(body.to_vec()))
                } else {
                    Ok(PppOutcome::None)
                }
            }
            PPP_LCP => self.handle_lcp(body),
            PPP_IPCP => {
                if self.phase == Phase::Lcp {
                    // Peer started IPCP early; ignore until LCP opens
                    Ok(PppOutcome::None)
                } else {
                    self.handle_ipcp(body)
                }
            }
            PPP_IPV6 => {
                // Drop unsolicited IPv6 packets when IPv4-only
                Ok(PppOutcome::None)
            }
            unsupported => {
                // RFC 1661 section 5.7: Protocol-Reject is only sent once LCP is Opened.
                if matches!(self.phase, Phase::Ipcp | Phase::Up) {
                    self.lcp_id = self.lcp_id.wrapping_add(1);
                    let mut rej = Vec::with_capacity(2 + body.len().min(64));
                    rej.extend_from_slice(&unsupported.to_be_bytes());
                    rej.extend_from_slice(&body[..body.len().min(64)]);
                    let pkt = encode_ppp_control(PPP_LCP, CODE_PROTO_REJ, self.lcp_id, &rej);
                    Ok(PppOutcome::Send(vec![pkt]))
                } else {
                    Ok(PppOutcome::None)
                }
            }
        }
    }

    fn handle_lcp(&mut self, body: &[u8]) -> Result<PppOutcome> {
        let Some((code, id, data)) = parse_control_packet(body) else {
            return Ok(PppOutcome::None);
        };

        let mut out = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let mut rej = Vec::new();
                let mut nak = Vec::new();
                let mut seen_peer_magic = None;
                for (opt_type, opt_raw) in parse_options(data) {
                    match opt_type {
                        LCP_OPT_MRU if opt_raw.len() == 4 => {
                            let peer_mru = u16::from_be_bytes([opt_raw[2], opt_raw[3]]);
                            if peer_mru < 576 {
                                nak.extend_from_slice(&[LCP_OPT_MRU, 4]);
                                nak.extend_from_slice(&576u16.to_be_bytes());
                            } else {
                                self.peer_mru = peer_mru;
                            }
                        }
                        LCP_OPT_ACCM if opt_raw.len() == 6 => {
                            // Accept ACCM
                        }
                        LCP_OPT_MAGIC if opt_raw.len() == 6 => {
                            let peer_magic = u32::from_be_bytes([
                                opt_raw[2], opt_raw[3], opt_raw[4], opt_raw[5],
                            ]);
                            if peer_magic == 0 || peer_magic == self.magic {
                                let new_self = next_nonzero_magic(self.magic, peer_magic);
                                let suggested_peer = next_nonzero_magic(peer_magic, new_self);
                                self.magic = new_self;
                                nak.extend_from_slice(&[LCP_OPT_MAGIC, 6]);
                                nak.extend_from_slice(&suggested_peer.to_be_bytes());
                            } else {
                                seen_peer_magic = Some(peer_magic);
                            }
                        }
                        _ => {
                            // Reject PFC (7), ACFC (8), Auth, or unknown options
                            rej.extend_from_slice(opt_raw);
                        }
                    }
                }

                if !rej.is_empty() {
                    self.lcp_peer_acked = false;
                    out.push(encode_ppp_control(PPP_LCP, CODE_CONF_REJ, id, &rej));
                } else if !nak.is_empty() {
                    self.lcp_peer_acked = false;
                    out.push(encode_ppp_control(PPP_LCP, CODE_CONF_NAK, id, &nak));
                } else {
                    self.peer_magic = seen_peer_magic;
                    out.push(encode_ppp_control(PPP_LCP, CODE_CONF_ACK, id, data));
                    self.lcp_peer_acked = true;
                }
            }
            CODE_CONF_ACK => {
                if id == self.lcp_id {
                    self.lcp_self_acked = true;
                }
            }
            CODE_CONF_NAK => {
                if id != self.lcp_id {
                    return Ok(PppOutcome::None);
                }
                if self.lcp_retries >= MAX_NEGOTIATION_RETRIES {
                    bail!("LCP negotiation exceeded {MAX_NEGOTIATION_RETRIES} Conf-Nak retries");
                }
                self.lcp_retries += 1;
                for (opt_type, opt_raw) in parse_options(data) {
                    match opt_type {
                        LCP_OPT_MRU if opt_raw.len() == 4 => {
                            let suggested = u16::from_be_bytes([opt_raw[2], opt_raw[3]]);
                            if suggested >= 576 {
                                self.mru = suggested;
                            }
                        }
                        LCP_OPT_MAGIC if opt_raw.len() == 6 => {
                            let avoid = self.peer_magic.unwrap_or(self.magic);
                            self.magic = next_nonzero_magic(self.magic, avoid);
                        }
                        _ => {}
                    }
                }
                self.lcp_self_acked = false;
                self.lcp_id = self.lcp_id.wrapping_add(1);
                out.push(self.build_lcp_conf_req());
            }
            CODE_CONF_REJ => {
                if id != self.lcp_id {
                    return Ok(PppOutcome::None);
                }
                if self.lcp_retries >= MAX_NEGOTIATION_RETRIES {
                    bail!("LCP negotiation exceeded {MAX_NEGOTIATION_RETRIES} Conf-Reject retries");
                }
                self.lcp_retries += 1;
                for (opt_type, _) in parse_options(data) {
                    match opt_type {
                        LCP_OPT_MRU => self.lcp_send_mru = false,
                        LCP_OPT_MAGIC => self.lcp_send_magic = false,
                        _ => {}
                    }
                }
                self.lcp_self_acked = false;
                self.lcp_id = self.lcp_id.wrapping_add(1);
                out.push(self.build_lcp_conf_req());
            }
            CODE_TERM_REQ => {
                self.phase = Phase::Terminated;
                out.push(encode_ppp_control(PPP_LCP, CODE_TERM_ACK, id, &[]));
                return Ok(PppOutcome::Terminate { frames: out });
            }
            CODE_TERM_ACK => {
                self.phase = Phase::Terminated;
                return Ok(PppOutcome::Terminate { frames: out });
            }
            CODE_ECHO_REQ => {
                let extra_len = data.len().saturating_sub(4).min(MAX_ECHO_PAYLOAD);
                let mut reply = Vec::with_capacity(4 + extra_len);
                reply.extend_from_slice(&self.magic.to_be_bytes());
                if extra_len > 0 {
                    reply.extend_from_slice(&data[4..4 + extra_len]);
                }
                out.push(encode_ppp_control(PPP_LCP, CODE_ECHO_REP, id, &reply));
            }
            CODE_ECHO_REP => {
                if id == self.echo_id && data.len() >= 4 {
                    let rep_magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                    let magic_ok = match self.peer_magic {
                        Some(pm) => rep_magic == pm,
                        None => rep_magic != self.magic,
                    };
                    if magic_ok {
                        self.outstanding_echoes = 0;
                    }
                }
            }
            CODE_CODE_REJ | CODE_PROTO_REJ => {
                // Ignore non-fatal rejections
            }
            _ => {}
        }

        if self.phase == Phase::Lcp && self.lcp_self_acked && self.lcp_peer_acked {
            self.phase = Phase::Ipcp;
            self.ipcp_retries = 0;
            out.push(self.build_ipcp_conf_req());
        }

        if out.is_empty() {
            Ok(PppOutcome::None)
        } else {
            Ok(PppOutcome::Send(out))
        }
    }

    fn handle_ipcp(&mut self, body: &[u8]) -> Result<PppOutcome> {
        let Some((code, id, data)) = parse_control_packet(body) else {
            return Ok(PppOutcome::None);
        };

        let mut out = Vec::new();
        match code {
            CODE_CONF_REQ => {
                let mut rej = Vec::new();
                for (opt_type, opt_raw) in parse_options(data) {
                    match opt_type {
                        IPCP_OPT_IP_ADDR if opt_raw.len() == 6 => {
                            self.peer_ip =
                                Ipv4Addr::new(opt_raw[2], opt_raw[3], opt_raw[4], opt_raw[5]);
                        }
                        _ => {
                            // Reject Van Jacobson compression (2) and unknown options
                            rej.extend_from_slice(opt_raw);
                        }
                    }
                }
                if !rej.is_empty() {
                    self.ipcp_peer_acked = false;
                    out.push(encode_ppp_control(PPP_IPCP, CODE_CONF_REJ, id, &rej));
                } else {
                    out.push(encode_ppp_control(PPP_IPCP, CODE_CONF_ACK, id, data));
                    self.ipcp_peer_acked = true;
                }
            }
            CODE_CONF_ACK => {
                if id == self.ipcp_id {
                    self.ipcp_self_acked = true;
                }
            }
            CODE_CONF_NAK => {
                if id != self.ipcp_id {
                    return Ok(PppOutcome::None);
                }
                if self.ipcp_retries >= MAX_NEGOTIATION_RETRIES {
                    bail!("IPCP negotiation exceeded {MAX_NEGOTIATION_RETRIES} Conf-Nak retries");
                }
                self.ipcp_retries += 1;
                for (opt_type, opt_raw) in parse_options(data) {
                    if opt_raw.len() != 6 {
                        continue;
                    }
                    let ip = Ipv4Addr::new(opt_raw[2], opt_raw[3], opt_raw[4], opt_raw[5]);
                    match opt_type {
                        IPCP_OPT_IP_ADDR => self.local_ip = ip,
                        IPCP_OPT_DNS1 => self.dns1 = ip,
                        IPCP_OPT_DNS2 => self.dns2 = ip,
                        _ => {}
                    }
                }
                self.ipcp_self_acked = false;
                self.ipcp_id = self.ipcp_id.wrapping_add(1);
                out.push(self.build_ipcp_conf_req());
            }
            CODE_CONF_REJ => {
                if id != self.ipcp_id {
                    return Ok(PppOutcome::None);
                }
                if self.ipcp_retries >= MAX_NEGOTIATION_RETRIES {
                    bail!(
                        "IPCP negotiation exceeded {MAX_NEGOTIATION_RETRIES} Conf-Reject retries"
                    );
                }
                self.ipcp_retries += 1;
                for (opt_type, _) in parse_options(data) {
                    match opt_type {
                        IPCP_OPT_IP_ADDR => self.ipcp_send_ip = false,
                        IPCP_OPT_DNS1 => self.ipcp_send_dns1 = false,
                        IPCP_OPT_DNS2 => self.ipcp_send_dns2 = false,
                        _ => {}
                    }
                }
                self.ipcp_self_acked = false;
                self.ipcp_id = self.ipcp_id.wrapping_add(1);
                out.push(self.build_ipcp_conf_req());
            }
            CODE_TERM_REQ => {
                self.ipcp_self_acked = false;
                self.ipcp_peer_acked = false;
                self.phase = Phase::Terminated;
                out.push(encode_ppp_control(PPP_IPCP, CODE_TERM_ACK, id, &[]));
                return Ok(PppOutcome::Terminate { frames: out });
            }
            _ => {}
        }

        if self.phase == Phase::Ipcp && self.ipcp_self_acked && self.ipcp_peer_acked {
            if self.local_ip.is_unspecified() {
                bail!("IPCP completed without a valid assigned local IPv4 address");
            }
            let peer_ip = if self.peer_ip.is_unspecified() {
                self.local_ip
            } else {
                self.peer_ip
            };
            let mut dns_servers = Vec::new();
            for ip in [self.dns1, self.dns2] {
                if !ip.is_unspecified() && !dns_servers.contains(&ip) {
                    dns_servers.push(ip);
                }
            }
            let params = PppParams {
                local_ip: self.local_ip,
                peer_ip,
                mtu: self.mru.min(self.peer_mru),
                dns_servers,
            };
            self.phase = Phase::Up;
            self.params = Some(params.clone());
            return Ok(PppOutcome::Up {
                frames: out,
                params,
            });
        }

        if out.is_empty() {
            Ok(PppOutcome::None)
        } else {
            Ok(PppOutcome::Send(out))
        }
    }

    fn build_lcp_conf_req(&self) -> Vec<u8> {
        let mut opts = Vec::with_capacity(10);
        if self.lcp_send_mru {
            opts.push(LCP_OPT_MRU);
            opts.push(4);
            opts.extend_from_slice(&self.mru.to_be_bytes());
        }
        if self.lcp_send_magic {
            opts.push(LCP_OPT_MAGIC);
            opts.push(6);
            opts.extend_from_slice(&self.magic.to_be_bytes());
        }
        encode_ppp_control(PPP_LCP, CODE_CONF_REQ, self.lcp_id, &opts)
    }

    fn build_ipcp_conf_req(&self) -> Vec<u8> {
        let mut opts = Vec::with_capacity(18);
        if self.ipcp_send_ip {
            opts.push(IPCP_OPT_IP_ADDR);
            opts.push(6);
            opts.extend_from_slice(&self.local_ip.octets());
        }
        if self.ipcp_send_dns1 {
            opts.push(IPCP_OPT_DNS1);
            opts.push(6);
            opts.extend_from_slice(&self.dns1.octets());
        }
        if self.ipcp_send_dns2 {
            opts.push(IPCP_OPT_DNS2);
            opts.push(6);
            opts.extend_from_slice(&self.dns2.octets());
        }
        encode_ppp_control(PPP_IPCP, CODE_CONF_REQ, self.ipcp_id, &opts)
    }
}

pub trait PppFrameIo {
    fn read_frame<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
    ) -> impl Future<Output = Result<()>> + 'a;
    fn write_frame<'a>(&'a mut self, frame: &'a [u8]) -> impl Future<Output = Result<()>> + 'a;
}

/// Runs the shared LCP/IPCP negotiation loop for PPP-over-SSL providers (FortiNet and F5).
pub async fn negotiate_ppp<T: PppFrameIo>(
    io: &mut T,
    ppp: &mut PppEngine,
    provider_label: &str,
    timeout: Duration,
) -> Result<PppParams> {
    for frame in ppp.start() {
        io.write_frame(&frame)
            .await
            .with_context(|| format!("Failed writing initial {provider_label} PPP LCP frame"))?;
    }

    let handshake_deadline = tokio::time::Instant::now() + timeout;
    let mut retransmit_interval = tokio::time::interval(Duration::from_secs(3));
    retransmit_interval.tick().await;

    let mut read_buf = Vec::with_capacity(4096);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(handshake_deadline) => {
                bail!("{provider_label} PPP handshake timed out after {}s", timeout.as_secs());
            }
            _ = retransmit_interval.tick() => {
                for frame in ppp.next_retransmit_frames()? {
                    io.write_frame(&frame).await?;
                }
            }
            res = io.read_frame(&mut read_buf) => {
                res.with_context(|| format!("Failed reading {provider_label} PPP frame during negotiation"))?;
                match ppp.handle_frame(&read_buf)? {
                    PppOutcome::Send(frames) => {
                        for frame in frames {
                            io.write_frame(&frame).await?;
                        }
                        if let Some(params) = ppp.params().cloned() {
                            return Ok(params);
                        }
                    }
                    PppOutcome::Up { frames, params } => {
                        for frame in frames {
                            io.write_frame(&frame).await?;
                        }
                        return Ok(params);
                    }
                    PppOutcome::Terminate { frames } => {
                        for frame in frames {
                            let _ = io.write_frame(&frame).await;
                        }
                        bail!("{provider_label} gateway terminated PPP session during negotiation");
                    }
                    PppOutcome::IpPacket(_) | PppOutcome::None => {}
                }
            }
        }
    }
}

pub fn encode_ppp_frame(proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&proto.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_ppp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    if frame.is_empty() {
        return None;
    }
    // Support RFC 1661 Protocol-Field-Compression (1-byte odd protocol ID)
    if frame[0] & 0x01 == 0x01 {
        return Some((frame[0] as u16, &frame[1..]));
    }
    if frame.len() < 2 {
        return None;
    }
    let proto = u16::from_be_bytes([frame[0], frame[1]]);
    Some((proto, &frame[2..]))
}

fn encode_ppp_control(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let max_data = (u16::MAX as usize) - 4;
    let clamped = if data.len() > max_data {
        &data[..max_data]
    } else {
        data
    };
    let len = u16::try_from(4 + clamped.len()).expect("PPP control packet length fits in u16");
    let mut pkt = Vec::with_capacity(2 + len as usize);
    pkt.extend_from_slice(&proto.to_be_bytes());
    pkt.push(code);
    pkt.push(id);
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(clamped);
    pkt
}

fn parse_control_packet(body: &[u8]) -> Option<(u8, u8, &[u8])> {
    if body.len() < 4 {
        return None;
    }
    let code = body[0];
    let id = body[1];
    let len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if len < 4 || len > body.len() {
        return None;
    }
    Some((code, id, &body[4..len]))
}

fn parse_options(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx + 2 <= data.len() {
        let opt_type = data[idx];
        let opt_len = data[idx + 1] as usize;
        if opt_len < 2 || idx + opt_len > data.len() {
            break;
        }
        out.push((opt_type, &data[idx..idx + opt_len]));
        idx += opt_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_full_lcp_and_ipcp_negotiation_with_rejects_and_naks() {
        let mut engine = PppEngine::new(PppConfig {
            mru: 1354,
            initial_ip: None,
            initial_dns1: None,
            initial_dns2: None,
        });

        let start_frames = engine.start();
        assert_eq!(start_frames.len(), 1);
        let (proto, body) = decode_ppp_frame(&start_frames[0]).unwrap();
        assert_eq!(proto, PPP_LCP);
        let (code, req_id, _) = parse_control_packet(body).unwrap();
        assert_eq!(code, CODE_CONF_REQ);

        let peer_lcp_bad =
            encode_ppp_control(PPP_LCP, CODE_CONF_REQ, 10, &[1, 4, 0x05, 0x4a, 7, 2, 8, 2]);
        let PppOutcome::Send(replies) = engine.handle_frame(&peer_lcp_bad).unwrap() else {
            panic!("expected Conf-Reject");
        };
        let (_, rbody) = decode_ppp_frame(&replies[0]).unwrap();
        let (rcode, rid, rdata) = parse_control_packet(rbody).unwrap();
        assert_eq!(rcode, CODE_CONF_REJ);
        assert_eq!(rid, 10);
        assert_eq!(rdata, &[7, 2, 8, 2]);

        let peer_lcp_ok = encode_ppp_control(
            PPP_LCP,
            CODE_CONF_REQ,
            11,
            &[1, 4, 0x05, 0x4a, 5, 6, 0x11, 0x22, 0x33, 0x44],
        );
        let PppOutcome::Send(replies) = engine.handle_frame(&peer_lcp_ok).unwrap() else {
            panic!("expected Conf-Ack");
        };
        let (_, rbody) = decode_ppp_frame(&replies[0]).unwrap();
        assert_eq!(parse_control_packet(rbody).unwrap().0, CODE_CONF_ACK);

        let (_, req_body) = decode_ppp_frame(&start_frames[0]).unwrap();
        let (_, _, req_opts) = parse_control_packet(req_body).unwrap();
        let peer_lcp_ack = encode_ppp_control(PPP_LCP, CODE_CONF_ACK, req_id, req_opts);
        let PppOutcome::Send(ipcp_reqs) = engine.handle_frame(&peer_lcp_ack).unwrap() else {
            panic!("expected IPCP Conf-Req");
        };
        let (iproto, ibody) = decode_ppp_frame(&ipcp_reqs[0]).unwrap();
        assert_eq!(iproto, PPP_IPCP);
        let (icode, iid, _) = parse_control_packet(ibody).unwrap();
        assert_eq!(icode, CODE_CONF_REQ);

        let peer_ipcp_rej = encode_ppp_control(PPP_IPCP, CODE_CONF_REJ, iid, &[131, 6, 0, 0, 0, 0]);
        let PppOutcome::Send(ipcp_reqs2) = engine.handle_frame(&peer_ipcp_rej).unwrap() else {
            panic!("expected resend");
        };
        let (_, ibody2) = decode_ppp_frame(&ipcp_reqs2[0]).unwrap();
        let (_, iid2, _) = parse_control_packet(ibody2).unwrap();

        let peer_ipcp_nak = encode_ppp_control(
            PPP_IPCP,
            CODE_CONF_NAK,
            iid2,
            &[3, 6, 10, 212, 134, 50, 129, 6, 172, 16, 1, 38],
        );
        let PppOutcome::Send(ipcp_reqs3) = engine.handle_frame(&peer_ipcp_nak).unwrap() else {
            panic!("expected resend with assigned IP");
        };
        let (_, ibody3) = decode_ppp_frame(&ipcp_reqs3[0]).unwrap();
        let (_, iid3, iopts3) = parse_control_packet(ibody3).unwrap();

        let peer_ipcp_vj = encode_ppp_control(
            PPP_IPCP,
            CODE_CONF_REQ,
            20,
            &[2, 6, 0, 0x2d, 15, 0, 3, 6, 10, 212, 134, 1],
        );
        let PppOutcome::Send(vj_rej) = engine.handle_frame(&peer_ipcp_vj).unwrap() else {
            panic!("expected VJ reject");
        };
        let (_, vj_body) = decode_ppp_frame(&vj_rej[0]).unwrap();
        assert_eq!(parse_control_packet(vj_body).unwrap().0, CODE_CONF_REJ);

        let peer_ipcp_ok =
            encode_ppp_control(PPP_IPCP, CODE_CONF_REQ, 21, &[3, 6, 10, 212, 134, 1]);
        let PppOutcome::Send(ack_peer) = engine.handle_frame(&peer_ipcp_ok).unwrap() else {
            panic!("expected peer IPCP ack");
        };
        let (_, abody) = decode_ppp_frame(&ack_peer[0]).unwrap();
        assert_eq!(parse_control_packet(abody).unwrap().0, CODE_CONF_ACK);

        let peer_ipcp_ack = encode_ppp_control(PPP_IPCP, CODE_CONF_ACK, iid3, iopts3);
        let PppOutcome::Up { params, .. } = engine.handle_frame(&peer_ipcp_ack).unwrap() else {
            panic!("expected PPP Up");
        };
        assert_eq!(params.local_ip, Ipv4Addr::new(10, 212, 134, 50));
        assert_eq!(params.peer_ip, Ipv4Addr::new(10, 212, 134, 1));
        assert_eq!(params.mtu, 1354);
        assert_eq!(params.dns_servers, vec![Ipv4Addr::new(172, 16, 1, 38)]);

        let ip_frame = vec![0x21, 0x45, 0x00, 0x00, 0x14];
        let mut fast = Vec::new();
        assert!(engine.try_copy_ip_fast(&ip_frame, &mut fast));
        assert_eq!(fast, vec![0x45, 0x00, 0x00, 0x14]);

        let echo_req = encode_ppp_control(
            PPP_LCP,
            CODE_ECHO_REQ,
            77,
            &[0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb],
        );
        let PppOutcome::Send(echo_rep) = engine.handle_frame(&echo_req).unwrap() else {
            panic!("expected Echo-Reply");
        };
        let (_, ebody) = decode_ppp_frame(&echo_rep[0]).unwrap();
        let (ecode, eid, edata) = parse_control_packet(ebody).unwrap();
        assert_eq!(ecode, CODE_ECHO_REP);
        assert_eq!(eid, 77);
        assert_eq!(&edata[4..], &[0xaa, 0xbb]);

        // Echo reply validates id and peer magic
        let echo_sent = engine.build_echo_request();
        let (_, sbody) = decode_ppp_frame(&echo_sent).unwrap();
        let (_, sent_id, _) = parse_control_packet(sbody).unwrap();
        assert_eq!(engine.outstanding_echoes(), 1);

        let wrong_id = encode_ppp_control(
            PPP_LCP,
            CODE_ECHO_REP,
            sent_id.wrapping_add(1),
            &[0x11, 0x22, 0x33, 0x44],
        );
        engine.handle_frame(&wrong_id).unwrap();
        assert_eq!(engine.outstanding_echoes(), 1);

        let wrong_magic =
            encode_ppp_control(PPP_LCP, CODE_ECHO_REP, sent_id, &[0x99, 0x99, 0x99, 0x99]);
        engine.handle_frame(&wrong_magic).unwrap();
        assert_eq!(engine.outstanding_echoes(), 1);

        let good_rep =
            encode_ppp_control(PPP_LCP, CODE_ECHO_REP, sent_id, &[0x11, 0x22, 0x33, 0x44]);
        engine.handle_frame(&good_rep).unwrap();
        assert_eq!(engine.outstanding_echoes(), 0);
    }

    #[test]
    fn test_protocol_reject_guards_nak_cap_magic_and_ipcp_term() {
        let mut engine = PppEngine::new(PppConfig {
            mru: 1354,
            initial_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            initial_dns1: None,
            initial_dns2: None,
        });
        let start_frames = engine.start();
        let (_, sbody) = decode_ppp_frame(&start_frames[0]).unwrap();
        let (_, req_id, req_opts) = parse_control_packet(sbody).unwrap();

        // Pre-LCP Protocol-Reject must NOT be emitted
        let ccp = encode_ppp_control(PPP_CCP, CODE_CONF_REQ, 1, &[18, 6, 0, 0, 0, 1]);
        assert_eq!(engine.handle_frame(&ccp).unwrap(), PppOutcome::None);

        // Open LCP, verify peer magic collision never yields 0
        let peer_same_magic = encode_ppp_control(
            PPP_LCP,
            CODE_CONF_REQ,
            1,
            &[1, 4, 0x05, 0x4a, 5, 6, 0xff, 0xff, 0xff, 0xfe],
        );
        engine.magic = 0xffff_fffe;
        let PppOutcome::Send(nak_frames) = engine.handle_frame(&peer_same_magic).unwrap() else {
            panic!("expected magic NAK");
        };
        let (_, nbody) = decode_ppp_frame(&nak_frames[0]).unwrap();
        let (_, _, nopts) = parse_control_packet(nbody).unwrap();
        let suggested = u32::from_be_bytes([nopts[2], nopts[3], nopts[4], nopts[5]]);
        assert_ne!(suggested, 0);
        assert_ne!(engine.magic, 0);
        assert_ne!(suggested, engine.magic);

        // Verify lcp_peer_acked is reset on subsequent bad CONF_REQ
        let peer_good = encode_ppp_control(PPP_LCP, CODE_CONF_REQ, 2, &[1, 4, 0x05, 0x4a]);
        engine.handle_frame(&peer_good).unwrap();
        assert!(engine.lcp_peer_acked);
        let peer_bad = encode_ppp_control(PPP_LCP, CODE_CONF_REQ, 3, &[7, 2]);
        engine.handle_frame(&peer_bad).unwrap();
        assert!(!engine.lcp_peer_acked);

        // Transition to Ipcp and verify CCP now emits Protocol-Reject
        engine.handle_frame(&peer_good).unwrap();
        let ack_lcp = encode_ppp_control(PPP_LCP, CODE_CONF_ACK, engine.lcp_id, req_opts);
        let _ = engine.handle_frame(&ack_lcp).unwrap();
        let PppOutcome::Send(rep) = engine.handle_frame(&ccp).unwrap() else {
            panic!("expected Protocol-Reject once LCP opened");
        };
        let (proto, body) = decode_ppp_frame(&rep[0]).unwrap();
        assert_eq!(proto, PPP_LCP);
        let (code, _, data) = parse_control_packet(body).unwrap();
        assert_eq!(code, CODE_PROTO_REJ);
        assert_eq!(&data[0..2], &PPP_CCP.to_be_bytes());

        // IPCP Term-Req terminates session and subsequent frames are ignored
        let ipcp_term = encode_ppp_control(PPP_IPCP, CODE_TERM_REQ, 9, &[]);
        let PppOutcome::Terminate { frames } = engine.handle_frame(&ipcp_term).unwrap() else {
            panic!("expected IPCP Terminate");
        };
        let (tproto, tbody) = decode_ppp_frame(&frames[0]).unwrap();
        assert_eq!(tproto, PPP_IPCP);
        assert_eq!(parse_control_packet(tbody).unwrap().0, CODE_TERM_ACK);
        assert_eq!(engine.handle_frame(&ccp).unwrap(), PppOutcome::None);

        // LCP Conf-Nak retry cap prevents infinite loop
        let mut engine2 = PppEngine::new(PppConfig {
            mru: 1354,
            initial_ip: None,
            initial_dns1: None,
            initial_dns2: None,
        });
        let _ = engine2.start();
        let mut saw_err = false;
        for _ in 0..=MAX_NEGOTIATION_RETRIES {
            let nak = encode_ppp_control(PPP_LCP, CODE_CONF_NAK, engine2.lcp_id, &[1, 4, 0x05, 0x00]);
            if engine2.handle_frame(&nak).is_err() {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "expected LCP Conf-Nak retry cap error");
        let _ = req_id;
    }
}
