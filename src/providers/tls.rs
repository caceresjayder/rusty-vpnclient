use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub enum TlsVerifyMode {
    SystemRoots,
    PinnedSha256([u8; 32]),
    Insecure,
}

#[derive(Debug)]
struct GatewayCertVerifier {
    mode: InnerVerifyMode,
    provider: Arc<CryptoProvider>,
}

#[derive(Debug)]
enum InnerVerifyMode {
    SystemRoots(Arc<WebPkiServerVerifier>),
    PinnedSha256([u8; 32]),
    Insecure,
}

#[allow(deprecated)]
pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

impl GatewayCertVerifier {
    fn new(mode: &TlsVerifyMode) -> Result<Self> {
        let provider = ring_provider();
        let inner = match mode {
            TlsVerifyMode::PinnedSha256(fp) => InnerVerifyMode::PinnedSha256(*fp),
            TlsVerifyMode::Insecure => InnerVerifyMode::Insecure,
            TlsVerifyMode::SystemRoots => {
                let mut roots = RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                for cert in native.certs {
                    let _ = roots.add(cert);
                }
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let webpki = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .context("failed building WebPkiServerVerifier")?;
                InnerVerifyMode::SystemRoots(webpki)
            }
        };

        Ok(Self {
            mode: inner,
            provider,
        })
    }
}

pub fn sha256_fingerprint_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    hex::encode(digest)
}

/// Extracts a 64-char SHA-256 hex digest from a TLS verification error message
/// (e.g. `--trusted-cert <64hex>` or `got <64hex>`).
pub fn extract_untrusted_cert_fingerprint(err_text: &str) -> Option<String> {
    for marker in ["--trusted-cert ", "got "] {
        if let Some(idx) = err_text.find(marker) {
            let rest = &err_text[idx + marker.len()..];
            let candidate: String = rest
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if candidate.len() == 64 {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn format_fingerprint_colons(hex64: &str) -> String {
    let upper = hex64.trim().to_ascii_uppercase();
    upper
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

impl ServerCertVerifier for GatewayCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        match &self.mode {
            InnerVerifyMode::Insecure => Ok(ServerCertVerified::assertion()),
            InnerVerifyMode::PinnedSha256(expected) => {
                let actual = Sha256::digest(end_entity.as_ref());
                if actual.as_slice() == expected.as_slice() {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(RustlsError::General(format!(
                        "gateway certificate SHA-256 mismatch: expected {}, got {}",
                        hex::encode(expected),
                        hex::encode(actual)
                    )))
                }
            }
            InnerVerifyMode::SystemRoots(webpki) => {
                match webpki.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(v) => Ok(v),
                    Err(err) => {
                        let actual = sha256_fingerprint_hex(end_entity.as_ref());
                        Err(RustlsError::General(format!(
                            "gateway TLS certificate verification failed ({err}); if this gateway uses a self-signed or private CA cert, retry with --trusted-cert {actual}"
                        )))
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_client_config(mode: &TlsVerifyMode) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(GatewayCertVerifier::new(mode)?);
    let provider = ring_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed configuring TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Applies Linux `SO_MARK` to a socket descriptor so daemon-originated traffic bypasses VPN routing loops.
#[cfg(target_os = "linux")]
pub fn set_socket_mark(fd: RawFd, mark: u32) -> Result<()> {
    if mark == 0 {
        return Ok(());
    }
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("setsockopt(SO_MARK=0x{mark:x}) on gateway socket failed: {err}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_socket_mark(_fd: i32, _mark: u32) -> Result<()> {
    Ok(())
}

pub async fn resolve_gateway_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let target = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .with_context(|| format!("DNS lookup for {target} timed out"))?
    .with_context(|| format!("DNS lookup for {target} failed"))?
    .collect();

    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .copied()
        .or_else(|| addrs.into_iter().next())
        .with_context(|| format!("DNS lookup for {target} returned no addresses"))
}

pub async fn connect_tls_addr(
    addr: SocketAddr,
    sni_host: &str,
    mode: &TlsVerifyMode,
) -> Result<TlsStream<TcpStream>> {
    connect_tls_addr_marked(addr, sni_host, mode, None).await
}

pub async fn connect_tls_addr_marked(
    addr: SocketAddr,
    sni_host: &str,
    mode: &TlsVerifyMode,
    so_mark: Option<u32>,
) -> Result<TlsStream<TcpStream>> {
    let tcp = if let Some(mark) = so_mark.filter(|&m| m != 0) {
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4().context("failed creating IPv4 TCP socket")?
        } else {
            TcpSocket::new_v6().context("failed creating IPv6 TCP socket")?
        };
        #[cfg(target_os = "linux")]
        set_socket_mark(sock.as_raw_fd(), mark)?;
        #[cfg(not(target_os = "linux"))]
        let _ = mark;
        tokio::time::timeout(Duration::from_secs(15), sock.connect(addr))
            .await
            .with_context(|| format!("TCP connect to {addr} timed out"))?
            .with_context(|| format!("TCP connect to {addr} failed"))?
    } else {
        tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
            .await
            .with_context(|| format!("TCP connect to {addr} timed out"))?
            .with_context(|| format!("TCP connect to {addr} failed"))?
    };

    tcp.set_nodelay(true)
        .context("failed setting TCP_NODELAY on gateway socket")?;

    let server_name = ServerName::try_from(sni_host.to_string())
        .with_context(|| format!("invalid TLS server name '{sni_host}'"))?;

    let client_cfg = build_client_config(mode)?;
    let connector = TlsConnector::from(client_cfg);

    let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .with_context(|| format!("TLS handshake with {addr} timed out"))?
        .with_context(|| format!("TLS handshake with {addr} failed"))?;

    Ok(tls)
}

pub async fn connect_tls(
    host: &str,
    port: u16,
    mode: &TlsVerifyMode,
) -> Result<TlsStream<TcpStream>> {
    let addr = resolve_gateway_addr(host, port).await?;
    connect_tls_addr(addr, host, mode).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_test_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = cert.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&Sha256::digest(der.as_ref()));
        (der, key, fp)
    }

    #[tokio::test]
    async fn test_pinned_and_system_roots_verification() {
        let (cert, key, fp) = make_test_cert();
        let provider = ring_provider();
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        // 1. SystemRoots should fail on self-signed cert and mention fingerprint
        let err = connect_tls("127.0.0.1", port, &TlsVerifyMode::SystemRoots)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(&hex::encode(fp)), "unexpected error: {msg}");

        // 2. Wrong pin should fail
        let wrong_fp = [0u8; 32];
        let err_pin = connect_tls("127.0.0.1", port, &TlsVerifyMode::PinnedSha256(wrong_fp))
            .await
            .unwrap_err();
        assert!(format!("{err_pin:#}").contains(&hex::encode(fp)));

        // 3. Correct pin should succeed
        let mut stream = connect_tls("127.0.0.1", port, &TlsVerifyMode::PinnedSha256(fp))
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        server_task.abort();
    }

    #[test]
    fn test_extract_and_format_untrusted_fingerprint() {
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let msg1 = format!(
            "gateway TLS certificate verification failed (UnknownIssuer); retry with --trusted-cert {hex64}"
        );
        assert_eq!(
            extract_untrusted_cert_fingerprint(&msg1).as_deref(),
            Some(hex64)
        );

        let msg2 = format!(
            "gateway certificate SHA-256 mismatch: expected {}, got {}",
            "00".repeat(32),
            hex64
        );
        assert_eq!(
            extract_untrusted_cert_fingerprint(&msg2).as_deref(),
            Some(hex64)
        );

        assert_eq!(extract_untrusted_cert_fingerprint("some other error"), None);
        assert!(format_fingerprint_colons(hex64).starts_with("01:23:45:67:"));
    }
}
