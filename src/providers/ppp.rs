use std::net::Ipv4Addr;

use anyhow::{bail, Result};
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
                if self.lcp_retries >= 10 {
                    bail!("LCP negotiation failed after 10 retries");
                }
                self.lcp_retries += 1;
                Ok(vec![self.build_lcp_conf_req()])
            }
            Phase::Ipcp => {
                if self.ipcp_self_acked {
                    return Ok(Vec::new());
                }
                if self.ipcp_retries >= 10 {
                    bail!("IPCP negotiation failed after 10 retries");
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

    pub fn handle_frame(&mut self, frame: &[u8]) -> Result<PppOutcome> {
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
                if self.phase != Phase::Terminated {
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
                            if peer_magic == self.magic {
                                self.magic = self.magic.wrapping_add(1).max(1);
                                nak.extend_from_slice(&[LCP_OPT_MAGIC, 6]);
                                nak.extend_from_slice(&peer_magic.wrapping_add(2).to_be_bytes());
                            }
                        }
                        _ => {
                            // Reject PFC (7), ACFC (8), Auth, or unknown options
                            rej.extend_from_slice(opt_raw);
                        }
                    }
                }

                if !rej.is_empty() {
                    out.push(encode_ppp_control(PPP_LCP, CODE_CONF_REJ, id, &rej));
                } else if !nak.is_empty() {
                    out.push(encode_ppp_control(PPP_LCP, CODE_CONF_NAK, id, &nak));
                } else {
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
                for (opt_type, opt_raw) in parse_options(data) {
                    match opt_type {
                        LCP_OPT_MRU if opt_raw.len() == 4 => {
                            let suggested = u16::from_be_bytes([opt_raw[2], opt_raw[3]]);
                            if suggested >= 576 {
                                self.mru = suggested;
                            }
                        }
                        LCP_OPT_MAGIC if opt_raw.len() == 6 => {
                            let mut new_magic = self.magic.wrapping_add(0x1357_2468);
                            if new_magic == 0 {
                                new_magic = 1;
                            }
                            self.magic = new_magic;
                        }
                        _ => {}
                    }
                }
                self.lcp_id = self.lcp_id.wrapping_add(1);
                out.push(self.build_lcp_conf_req());
            }
            CODE_CONF_REJ => {
                for (opt_type, _) in parse_options(data) {
                    match opt_type {
                        LCP_OPT_MRU => self.lcp_send_mru = false,
                        LCP_OPT_MAGIC => self.lcp_send_magic = false,
                        _ => {}
                    }
                }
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
                let mut reply = Vec::with_capacity(4 + data.len().saturating_sub(4));
                reply.extend_from_slice(&self.magic.to_be_bytes());
                if data.len() > 4 {
                    reply.extend_from_slice(&data[4..]);
                }
                out.push(encode_ppp_control(PPP_LCP, CODE_ECHO_REP, id, &reply));
            }
            CODE_ECHO_REP => {
                self.outstanding_echoes = 0;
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
                self.ipcp_id = self.ipcp_id.wrapping_add(1);
                out.push(self.build_ipcp_conf_req());
            }
            CODE_CONF_REJ => {
                for (opt_type, _) in parse_options(data) {
                    match opt_type {
                        IPCP_OPT_IP_ADDR => self.ipcp_send_ip = false,
                        IPCP_OPT_DNS1 => self.ipcp_send_dns1 = false,
                        IPCP_OPT_DNS2 => self.ipcp_send_dns2 = false,
                        _ => {}
                    }
                }
                self.ipcp_id = self.ipcp_id.wrapping_add(1);
                out.push(self.build_ipcp_conf_req());
            }
            CODE_TERM_REQ => {
                out.push(encode_ppp_control(PPP_IPCP, CODE_TERM_ACK, id, &[]));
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
    let len = (4 + data.len()) as u16;
    let mut pkt = Vec::with_capacity(2 + len as usize);
    pkt.extend_from_slice(&proto.to_be_bytes());
    pkt.push(code);
    pkt.push(id);
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(data);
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

        // 1. Peer sends LCP Conf-Req with MRU(1354) + PFC(7) + ACFC(8)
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

        // 2. Peer resends LCP Conf-Req with MRU(1354) + Magic(0x11223344)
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

        // 3. Peer Acks our LCP Conf-Req -> transitions to IPCP and emits IPCP Conf-Req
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

        // 4. Peer rejects DNS2(131) -> engine drops DNS2 and resends IPCP Conf-Req
        let peer_ipcp_rej = encode_ppp_control(PPP_IPCP, CODE_CONF_REJ, iid, &[131, 6, 0, 0, 0, 0]);
        let PppOutcome::Send(ipcp_reqs2) = engine.handle_frame(&peer_ipcp_rej).unwrap() else {
            panic!("expected resend");
        };
        let (_, ibody2) = decode_ppp_frame(&ipcp_reqs2[0]).unwrap();
        let (_, iid2, _) = parse_control_packet(ibody2).unwrap();

        // 5. Peer Naks IPCP with assigned IP 10.212.134.50 and DNS1 172.16.1.38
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

        // 6. Peer sends IPCP Conf-Req with VJ(2) + PeerIP(10.212.134.1) -> we reject VJ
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

        // 7. Peer resends IPCP Conf-Req with only PeerIP(10.212.134.1)
        let peer_ipcp_ok =
            encode_ppp_control(PPP_IPCP, CODE_CONF_REQ, 21, &[3, 6, 10, 212, 134, 1]);
        let PppOutcome::Send(ack_peer) = engine.handle_frame(&peer_ipcp_ok).unwrap() else {
            panic!("expected peer IPCP ack");
        };
        let (_, abody) = decode_ppp_frame(&ack_peer[0]).unwrap();
        assert_eq!(parse_control_packet(abody).unwrap().0, CODE_CONF_ACK);

        // 8. Peer Acks our IPCP Conf-Req -> Link UP!
        let peer_ipcp_ack = encode_ppp_control(PPP_IPCP, CODE_CONF_ACK, iid3, iopts3);
        let PppOutcome::Up { params, .. } = engine.handle_frame(&peer_ipcp_ack).unwrap() else {
            panic!("expected PPP Up");
        };
        assert_eq!(params.local_ip, Ipv4Addr::new(10, 212, 134, 50));
        assert_eq!(params.peer_ip, Ipv4Addr::new(10, 212, 134, 1));
        assert_eq!(params.mtu, 1354);
        assert_eq!(params.dns_servers, vec![Ipv4Addr::new(172, 16, 1, 38)]);

        // 9. Compressed 1-byte IPv4 protocol frame (0x21) decodes cleanly
        let ip_frame = vec![0x21, 0x45, 0x00, 0x00, 0x14];
        match engine.handle_frame(&ip_frame).unwrap() {
            PppOutcome::IpPacket(pkt) => assert_eq!(pkt, vec![0x45, 0x00, 0x00, 0x14]),
            other => panic!("expected IpPacket, got {other:?}"),
        }

        // 10. LCP Echo-Request -> Echo-Reply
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
    }

    #[test]
    fn test_protocol_reject_and_terminate() {
        let mut engine = PppEngine::new(PppConfig {
            mru: 1354,
            initial_ip: None,
            initial_dns1: None,
            initial_dns2: None,
        });
        engine.start();

        // Unsupported CCP -> Protocol-Reject
        let ccp = encode_ppp_control(PPP_CCP, CODE_CONF_REQ, 1, &[18, 6, 0, 0, 0, 1]);
        let PppOutcome::Send(rep) = engine.handle_frame(&ccp).unwrap() else {
            panic!("expected Protocol-Reject");
        };
        let (proto, body) = decode_ppp_frame(&rep[0]).unwrap();
        assert_eq!(proto, PPP_LCP);
        let (code, _, data) = parse_control_packet(body).unwrap();
        assert_eq!(code, CODE_PROTO_REJ);
        assert_eq!(&data[0..2], &PPP_CCP.to_be_bytes());

        // Terminate-Request -> Terminate-Ack + Terminate outcome
        let term = encode_ppp_control(PPP_LCP, CODE_TERM_REQ, 5, &[]);
        let PppOutcome::Terminate { frames } = engine.handle_frame(&term).unwrap() else {
            panic!("expected Terminate");
        };
        let (_, tbody) = decode_ppp_frame(&frames[0]).unwrap();
        assert_eq!(parse_control_packet(tbody).unwrap().0, CODE_TERM_ACK);
    }
}
