//! TLS: самоподписанный сертификат сервера (rcgen, без openssl), настройки rustls,
//! подключение клиента со сверкой отпечатка сертификата из кода подключения.

#![cfg_attr(not(feature = "tls"), allow(dead_code))]

use std::path::Path;

pub const MISMATCH: &str = "сертификат сервера не совпадает с кодом подключения — это не тот сервер (или его переустановили)";

#[cfg(feature = "tls")]
mod imp {
    use super::super::code::sha256_hex;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, SignatureScheme, StreamOwned};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    pub type Stream = StreamOwned<ClientConnection, TcpStream>;

    /// ring — тот же, что у ureq (aws-lc с постквантовым обменом ключей требует cmake и компилятор C).
    #[allow(deprecated)]
    fn provider() -> Arc<CryptoProvider> {
        Arc::new(ring::default_provider())
    }

    fn write_private(path: &Path, data: &str) -> Result<(), String> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// Сертификат и ключ сервера (server/cert.pem, key.pem — те же файлы, что у прежней службы).
    /// Возвращает (сертификат DER, ключ DER, отпечаток sha256).
    pub fn ensure_cert(dir: &Path) -> Result<(Vec<u8>, Vec<u8>, String), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        crate::sys::secure_dir(dir);
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        if !(cert.exists() && key.exists()) {
            let mut params = rcgen::CertificateParams::new(vec!["netmon".to_string()]).map_err(|e| e.to_string())?;
            params.distinguished_name = rcgen::DistinguishedName::new();
            params.distinguished_name.push(rcgen::DnType::CommonName, "netmon");
            let year = 1970 + (crate::store::now() / 31_556_952.0) as i32;
            params.not_before = rcgen::date_time_ymd(year - 1, 1, 1);
            params.not_after = rcgen::date_time_ymd(year + 10, 1, 1);
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| tr!("ключ: {}", e))?;
            let c = params.self_signed(&kp).map_err(|e| tr!("сертификат: {}", e))?;
            write_private(&key, &kp.serialize_pem())?;
            std::fs::write(&cert, c.pem()).map_err(|e| format!("{}: {e}", cert.display()))?;
        }
        let c = CertificateDer::from_pem_file(&cert).map_err(|e| format!("{}: {e:?}", cert.display()))?;
        let k = PrivateKeyDer::from_pem_file(&key).map_err(|e| format!("{}: {e:?}", key.display()))?;
        let fp = sha256_hex(c.as_ref());
        Ok((c.to_vec(), k.secret_der().to_vec(), fp))
    }

    pub fn server_config(cert: &[u8], key: &[u8]) -> Result<Arc<ServerConfig>, String> {
        let k = PrivateKeyDer::try_from(key.to_vec()).map_err(|e| e.to_string())?;
        let cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert.to_vec())], k)
            .map_err(|e| format!("TLS: {e}"))?;
        Ok(Arc::new(cfg))
    }

    /// Проверка сервера — только по отпечатку сертификата (подпись рукопожатия проверяется как обычно).
    #[derive(Debug)]
    struct Pinned {
        fp: String,
        seen: Mutex<Option<String>>,
        algs: rustls::crypto::WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for Pinned {
        fn verify_server_cert(&self, end: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8],
            _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
            let fp = sha256_hex(end.as_ref());
            let ok = super::super::code::same(&fp, &self.fp);
            *self.seen.lock().unwrap() = Some(fp);
            if ok {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(crate::l10n::tl(super::MISMATCH).into()))
            }
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
            -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(m, c, d, &self.algs)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
            -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(m, c, d, &self.algs)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algs.supported_schemes()
        }
    }

    /// TLS-соединение с сервером netmon; сертификат должен совпасть с отпечатком fp.
    pub fn connect(addr: &str, port: u16, fp: &str) -> Result<Stream, String> {
        let prov = provider();
        let pinned = Arc::new(Pinned { fp: fp.to_string(), seen: Mutex::new(None), algs: prov.signature_verification_algorithms });
        let cfg = ClientConfig::builder_with_provider(prov)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(pinned.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(addr.to_string()).map_err(|e| tr!("адрес {}: {}", addr, e))?;
        let sa = (addr, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or(crate::l10n::tl("нет адреса"))?;
        let tcp = TcpStream::connect_timeout(&sa, Duration::from_secs(10)).map_err(|e| e.to_string())?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));
        let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            if let Err(e) = s.conn.complete_io(&mut s.sock) {
                let seen = pinned.seen.lock().unwrap().clone();
                if seen.is_some_and(|f| f != fp) {
                    return Err(crate::l10n::tl(super::MISMATCH).into());
                }
                return Err(format!("TLS: {e}"));
            }
        }
        Ok(s)
    }
}

#[cfg(feature = "tls")]
pub use imp::*;

#[cfg(not(feature = "tls"))]
mod imp {
    use std::path::Path;
    const NO: &str = "служба собрана без TLS (фича tls) — сбор с других компьютеров недоступен";
    pub type Stream = std::net::TcpStream;
    pub struct ServerConfig;
    pub fn ensure_cert(_dir: &Path) -> Result<(Vec<u8>, Vec<u8>, String), String> {
        Err(crate::l10n::tl(NO).into())
    }
    pub fn server_config(_cert: &[u8], _key: &[u8]) -> Result<std::sync::Arc<ServerConfig>, String> {
        Err(crate::l10n::tl(NO).into())
    }
    pub fn connect(_addr: &str, _port: u16, _fp: &str) -> Result<Stream, String> {
        Err(crate::l10n::tl(NO).into())
    }
}

#[cfg(not(feature = "tls"))]
pub use imp::*;

/// Только отпечаток (для кода подключения).
pub fn fingerprint(dir: &Path) -> Result<String, String> {
    ensure_cert(dir).map(|(_, _, fp)| fp)
}
