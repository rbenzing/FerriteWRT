//! Self-signed certificate management and rustls server configuration.
//!
//! On first boot [`ensure_cert`] generates a P-384 key and a 10-year self-signed
//! certificate signed with ECDSA and SHA-384 (CN `ferritewrt`, SAN `ferritewrt.lan`,
//! `ferritewrt` + the caller's extra names or addresses, e.g. the LAN IP) and stores them
//! atomically under the TLS directory. An existing certificate and key are reused, P-256 or
//! P-384 (earlier builds generated P-256). The SHA-256 [`fingerprint_sha256`] lets the UI
//! show what to pin. Crypto comes from the pure-Rust graviola provider (no ring/aws-lc).

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use p384::ecdsa::{DerSignature, SigningKey};
use p384::pkcs8::{EncodePrivateKey, LineEnding};
use rand::RngExt;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls_graviola::{kx, suites};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::oid::db::rfc5280::ID_KP_SERVER_AUTH;
use x509_cert::der::{Decode, DecodePem, Encode, EncodePem};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

/// File name of the PEM private key inside the TLS directory.
pub const KEY_FILE: &str = owr_common::paths::TLS_KEY_FILE;
/// File name of the PEM certificate inside the TLS directory.
pub const CERT_FILE: &str = owr_common::paths::TLS_CERT_FILE;

/// DNS names always placed in the certificate.
const SAN_DNS: [&str; 2] = ["ferritewrt.lan", "ferritewrt"];
/// Bound on caller-supplied names (the list comes from configuration).
const MAX_EXTRA_SANS: usize = 16;
/// Certificates are valid from this instant (2025-01-01) so that a router booting with
/// an unset clock (1970) still produces a certificate that is valid once time is synced.
const NOT_BEFORE_UNIX: u64 = 1_735_689_600;
const VALIDITY: Duration = Duration::from_hours(10 * 365 * 24);

/// A DER-encoded certificate.
pub type CertDer = CertificateDer<'static>;

/// TLS setup failure.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("persisting {path}: {source}")]
    Persist {
        path: PathBuf,
        source: owr_common::AtomicWriteError,
    },
    #[error("certificate or key: {0}")]
    Crypto(String),
    #[error("rustls configuration: {0}")]
    Rustls(#[from] rustls::Error),
}

fn crypto<E: std::fmt::Display>(e: E) -> TlsError {
    TlsError::Crypto(e.to_string())
}

/// Install the graviola crypto provider as the process default (idempotent).
pub fn install_crypto_provider() {
    // Err means a provider is already installed, which is fine.
    let _ = rustls_graviola::default_provider().install_default();
}

/// Return the server certificate and key from `dir`, generating them if either file is
/// missing: a P-384 key and a certificate signed with ECDSA and SHA-384. The key is written
/// with mode 0600, the certificate with 0644.
///
/// A generated certificate lists `ferritewrt.lan`, `ferritewrt` and every entry of
/// `extra_sans` (IP addresses become IP SANs, anything else a DNS name), at most
/// [`MAX_EXTRA_SANS`] of them. An existing certificate is reused unchanged, whatever its
/// curve (earlier builds generated P-256): any PKCS#8 key the graviola provider loads (ECDSA
/// P-256 or P-384 in practice; the TLS 1.2 suite needs an ECDSA key). So a changed LAN
/// address only shows up in the certificate after it is regenerated (factory reset).
pub fn ensure_cert(
    dir: &Path,
    extra_sans: &[String],
) -> Result<(CertDer, PrivateKeyDer<'static>), TlsError> {
    let key_path = dir.join(KEY_FILE);
    let cert_path = dir.join(CERT_FILE);
    if !(key_path.is_file() && cert_path.is_file()) {
        tracing::info!(dir = %dir.display(), "generating self-signed TLS certificate");
        fs::create_dir_all(dir).map_err(|source| TlsError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let (cert_pem, key_pem) = generate_pem(extra_sans)?;
        persist(&key_path, key_pem.as_bytes(), 0o600)?;
        persist(&cert_path, cert_pem.as_bytes(), 0o644)?;
    }
    load(&cert_path, &key_path)
}

fn persist(path: &Path, content: &[u8], mode: u32) -> Result<(), TlsError> {
    owr_common::atomic_write(path, content, mode)
        .map(|_| ())
        .map_err(|source| TlsError::Persist {
            path: path.to_path_buf(),
            source,
        })
}

fn read(path: &Path) -> Result<zeroize::Zeroizing<String>, TlsError> {
    fs::read_to_string(path)
        .map(zeroize::Zeroizing::new)
        .map_err(|source| TlsError::Io {
            path: path.to_path_buf(),
            source,
        })
}

/// A private key readable by group or others is as good as leaked: tighten it to 0600
/// (warning, since something else changed it) before the key is used.
#[cfg(unix)]
fn enforce_key_mode(path: &Path) -> Result<(), TlsError> {
    use std::os::unix::fs::PermissionsExt;
    let io = |source: std::io::Error| TlsError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mode = fs::metadata(path).map_err(io)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{mode:03o}"),
            "TLS private key is accessible to group/others; restricting to 0600"
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io)?;
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn enforce_key_mode(_path: &Path) -> Result<(), TlsError> {
    Ok(())
}

fn load(cert_path: &Path, key_path: &Path) -> Result<(CertDer, PrivateKeyDer<'static>), TlsError> {
    let cert = Certificate::from_pem(read(cert_path)?.as_bytes()).map_err(crypto)?;
    let cert_der = CertificateDer::from(cert.to_der().map_err(crypto)?);
    enforce_key_mode(key_path)?;
    // Any PKCS#8 key, whatever its curve (earlier builds generated P-256): rustls checks
    // that it is a usable signing key when `server_config` builds the configuration.
    let key_der = PrivatePkcs8KeyDer::from_pem_slice(read(key_path)?.as_bytes())
        .map_err(|e| TlsError::Crypto(format!("{}: {e}", key_path.display())))?;
    Ok((cert_der, PrivateKeyDer::Pkcs8(key_der)))
}

/// Generate `(certificate PEM, private key PEM)`.
fn generate_pem(extra_sans: &[String]) -> Result<(String, zeroize::Zeroizing<String>), TlsError> {
    let key = random_signing_key()?;
    let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).map_err(crypto)?;
    let cert = certificate_builder(spki, extra_sans)?
        .build::<_, DerSignature>(&key)
        .map_err(crypto)?;
    let cert_pem = cert.to_pem(LineEnding::LF).map_err(crypto)?;
    let key_pem = key.to_pkcs8_pem(LineEnding::LF).map_err(crypto)?;
    Ok((cert_pem, key_pem))
}

fn random_signing_key() -> Result<SigningKey, TlsError> {
    let mut rng = rand::rng();
    // A random 48-byte string is outside the P-384 group order with probability ~2^-194.
    for _ in 0..8 {
        let mut bytes = zeroize::Zeroizing::new([0u8; 48]);
        rng.fill(&mut bytes[..]);
        if let Ok(key) = SigningKey::from_slice(&bytes[..]) {
            return Ok(key);
        }
    }
    Err(TlsError::Crypto("could not generate a P-384 key".into()))
}

/// Self-signed profile (issuer = subject) that adds no extensions of its own; the
/// extensions we want are added explicitly through the builder.
struct SelfSigned {
    subject: Name,
}

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

/// The `SubjectAltName` extension: the fixed DNS names plus `extra_sans`, de-duplicated.
fn subject_alt_name(extra_sans: &[String]) -> Result<SubjectAltName, TlsError> {
    if extra_sans.len() > MAX_EXTRA_SANS {
        return Err(TlsError::Crypto(format!(
            "at most {MAX_EXTRA_SANS} extra certificate names are supported"
        )));
    }
    let mut seen = Vec::<String>::new();
    let mut names = Vec::new();
    for name in SAN_DNS
        .iter()
        .copied()
        .chain(extra_sans.iter().map(String::as_str))
    {
        if seen.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            continue;
        }
        seen.push(name.to_owned());
        names.push(match name.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                GeneralName::IpAddress(OctetString::new(ip.octets()).map_err(crypto)?)
            }
            Ok(IpAddr::V6(ip)) => {
                GeneralName::IpAddress(OctetString::new(ip.octets()).map_err(crypto)?)
            }
            Err(_) if !name.is_empty() && name.len() <= 253 => {
                GeneralName::DnsName(Ia5String::new(name).map_err(crypto)?)
            }
            Err(_) => return Err(TlsError::Crypto("invalid certificate name".into())),
        });
    }
    Ok(SubjectAltName(names))
}

/// The builder for our self-signed certificate (serial, validity, subject, extensions) for
/// the public key `spki`; the caller signs it.
fn certificate_builder(
    spki: SubjectPublicKeyInfoOwned,
    extra_sans: &[String],
) -> Result<CertificateBuilder<SelfSigned>, TlsError> {
    let mut serial_bytes = [0u8; 16];
    rand::rng().fill(&mut serial_bytes);
    // Positive and non-zero leading byte, as required for an ASN.1 INTEGER serial.
    if let Some(first) = serial_bytes.first_mut() {
        *first = (*first & 0x3f) | 0x40;
    }
    let serial = SerialNumber::new(&serial_bytes).map_err(crypto)?;

    let not_before = UNIX_EPOCH
        .checked_add(Duration::from_secs(NOT_BEFORE_UNIX))
        .ok_or_else(|| TlsError::Crypto("validity start out of range".into()))?;
    let not_after = SystemTime::now()
        .max(not_before)
        .checked_add(VALIDITY)
        .ok_or_else(|| TlsError::Crypto("validity end out of range".into()))?;
    let validity = Validity::new(
        Time::try_from(not_before).map_err(crypto)?,
        Time::try_from(not_after).map_err(crypto)?,
    );

    let subject = Name::from_str("CN=ferritewrt").map_err(crypto)?;

    // Self-signed (issuer = subject), only the extensions we list explicitly.
    let mut builder =
        CertificateBuilder::new(SelfSigned { subject }, serial, validity, spki).map_err(crypto)?;
    builder
        .add_extension(&BasicConstraints {
            ca: false,
            path_len_constraint: None,
        })
        .map_err(crypto)?;
    builder
        .add_extension(&KeyUsage(KeyUsages::DigitalSignature.into()))
        .map_err(crypto)?;
    builder
        .add_extension(&ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]))
        .map_err(crypto)?;
    builder
        .add_extension(&subject_alt_name(extra_sans)?)
        .map_err(crypto)?;
    Ok(builder)
}

/// The crypto provider of the HTTPS server: graviola, narrowed to this policy.
///
/// * Cipher suites: AES-256-GCM only, one suite per protocol version. With graviola's full
///   list the client's order decides, and browsers put AES-128 first.
/// * Key exchange: the server accepts the hybrid post-quantum `X25519MLKEM768` and the
///   classical X25519, P-384 and P-256. Of the groups a client offers from this set, rustls
///   picks by its own ranking: the hybrid, then P-384, then X25519 and P-256 (between these
///   two the client's order decides). A client that offers the hybrid gets it, wherever it
///   ranks it; the order of the list below has no effect. The set is listed here rather than
///   inherited, so a provider update cannot add or drop a group unnoticed
///   (`tests/network.rs` pins what is negotiated).
fn server_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            suites::TLS13_AES_256_GCM_SHA384,
            suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ],
        kx_groups: vec![kx::X25519MLKEM768, &kx::X25519, &kx::P384, &kx::P256],
        ..rustls_graviola::default_provider()
    }
}

/// Build the rustls server configuration: TLS 1.2 and 1.3 with the policy of
/// `server_crypto_provider`, HTTP/1.1 ALPN, no client authentication.
pub fn server_config(cert: CertDer, key: PrivateKeyDer<'static>) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(server_crypto_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Build the server configuration from existing PEM files.
pub fn load_server_config_from(
    cert_path: &Path,
    key_path: &Path,
) -> Result<ServerConfig, TlsError> {
    let (cert, key) = load(cert_path, key_path)?;
    server_config(cert, key)
}

/// Load (or create) the certificate in `dir` and build the server configuration.
pub fn load_server_config(dir: &Path, extra_sans: &[String]) -> Result<ServerConfig, TlsError> {
    let (cert, key) = ensure_cert(dir, extra_sans)?;
    server_config(cert, key)
}

/// SHA-256 fingerprint of the certificate as uppercase colon-separated hex.
pub fn fingerprint_sha256(cert: &CertDer) -> String {
    let digest = Sha256::digest(cert.as_ref());
    let hex: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    hex.join(":")
}

/// Parse a DER certificate (used by tests and tooling).
pub fn parse_certificate(cert: &CertDer) -> Result<Certificate, TlsError> {
    Certificate::from_der(cert.as_ref()).map_err(crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::ext::pkix::name::GeneralName as Gn;

    #[test]
    fn generates_and_reuses_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let tls_dir = dir.path().join("tls");
        let (cert, key) = ensure_cert(&tls_dir, &[]).unwrap();
        assert!(tls_dir.join(KEY_FILE).is_file());
        assert!(tls_dir.join(CERT_FILE).is_file());
        assert!(matches!(key, PrivateKeyDer::Pkcs8(_)));

        // second call loads the very same certificate
        let (cert2, _) = ensure_cert(&tls_dir, &[]).unwrap();
        assert_eq!(cert, cert2);

        // only one file present -> both are regenerated
        fs::remove_file(tls_dir.join(KEY_FILE)).unwrap();
        let (cert3, _) = ensure_cert(&tls_dir, &[]).unwrap();
        assert_ne!(cert, cert3);
        assert!(tls_dir.join(KEY_FILE).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        ensure_cert(dir.path(), &[]).unwrap();
        let mode = |f: &str| {
            fs::metadata(dir.path().join(f))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(KEY_FILE), 0o600);
        assert_eq!(mode(CERT_FILE), 0o644);
    }

    #[test]
    fn certificate_contents() {
        let dir = tempfile::tempdir().unwrap();
        let (der, _) = ensure_cert(dir.path(), &[]).unwrap();
        let cert = parse_certificate(&der).unwrap();
        let tbs = cert.tbs_certificate();
        assert_eq!(tbs.subject().to_string(), "CN=ferritewrt");
        assert_eq!(tbs.issuer(), tbs.subject());
        assert_eq!(tbs.version(), x509_cert::Version::V3);
        let exts = tbs.extensions().unwrap();
        assert_eq!(exts.len(), 4);
        assert!(exts.iter().any(|e| e.extn_id == const_oid_san()));
        let san = san_of(&der);
        for name in SAN_DNS {
            assert!(
                san.iter()
                    .any(|n| matches!(n, Gn::DnsName(d) if d.as_str() == name)),
                "{name} missing"
            );
        }
        assert_eq!(san.len(), SAN_DNS.len());
        let years = tbs
            .validity()
            .not_after
            .to_unix_duration()
            .saturating_sub(tbs.validity().not_before.to_unix_duration())
            .as_secs()
            / (365 * 24 * 3600);
        assert!(years >= 10, "validity is {years} years");
    }

    fn san_of(der: &CertDer) -> Vec<Gn> {
        let cert = parse_certificate(der).unwrap();
        let exts = cert.tbs_certificate().extensions().unwrap();
        let ext = exts.iter().find(|e| e.extn_id == const_oid_san()).unwrap();
        SubjectAltName::from_der(ext.extn_value.as_bytes())
            .unwrap()
            .0
    }

    #[test]
    fn san_has_fixed_names_and_caller_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let extra = [
            "192.168.8.1".to_owned(),
            "127.0.0.1".to_owned(),
            "fd12:3456::1".to_owned(),
            "router.example".to_owned(),
            "FERRITEWRT.lan".to_owned(), // duplicate of a fixed name
        ];
        let (der, _) = ensure_cert(dir.path(), &extra).unwrap();
        let san = san_of(&der);
        let dns = |name: &str| {
            san.iter()
                .any(|n| matches!(n, Gn::DnsName(d) if d.as_str() == name))
        };
        let ip = |bytes: &[u8]| {
            san.iter()
                .any(|n| matches!(n, Gn::IpAddress(i) if i.as_bytes() == bytes))
        };
        assert!(dns("ferritewrt.lan") && dns("ferritewrt") && dns("router.example"));
        assert!(ip(&[192, 168, 8, 1]) && ip(&[127, 0, 0, 1]));
        assert!(ip(&"fd12:3456::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets()));
        assert_eq!(san.len(), 6, "duplicates must be dropped: {san:?}");
    }

    #[test]
    fn bad_extra_sans_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            ensure_cert(dir.path(), &[String::new()]),
            Err(TlsError::Crypto(_))
        ));
        let many: Vec<String> = (0..=MAX_EXTRA_SANS).map(|i| format!("h{i}.lan")).collect();
        assert!(matches!(
            ensure_cert(dir.path(), &many),
            Err(TlsError::Crypto(_))
        ));
        assert!(!dir.path().join(KEY_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn loose_key_permissions_are_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        ensure_cert(dir.path(), &[]).unwrap();
        let key = dir.path().join(KEY_FILE);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        ensure_cert(dir.path(), &[]).unwrap();
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // also on the path the server uses to load existing files
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        load_server_config_from(&dir.path().join(CERT_FILE), &key).unwrap();
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    fn const_oid_san() -> x509_cert::der::oid::ObjectIdentifier {
        x509_cert::der::oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME
    }

    #[test]
    fn builds_server_config_and_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = ensure_cert(dir.path(), &[]).unwrap();
        let fp = fingerprint_sha256(&cert);
        assert_eq!(fp.len(), 32 * 3 - 1);
        assert!(
            fp.split(':')
                .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
        );
        let cfg = server_config(cert, key).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(load_server_config(dir.path(), &[]).is_ok());
    }

    /// The named curve of the certificate's public key.
    fn curve_of(der: &CertDer) -> x509_cert::der::oid::ObjectIdentifier {
        parse_certificate(der)
            .unwrap()
            .tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .parameters
            .as_ref()
            .unwrap()
            .decode_as()
            .unwrap()
    }

    #[test]
    fn new_certificates_are_p384_signed_with_sha384() {
        use x509_cert::der::oid::db::rfc5912::{ECDSA_WITH_SHA_384, SECP_384_R_1};
        let dir = tempfile::tempdir().unwrap();
        let (der, _) = ensure_cert(dir.path(), &[]).unwrap();
        assert_eq!(curve_of(&der), SECP_384_R_1);
        let cert = parse_certificate(&der).unwrap();
        assert_eq!(cert.signature_algorithm().oid, ECDSA_WITH_SHA_384);
        assert_eq!(cert.tbs_certificate().signature().oid, ECDSA_WITH_SHA_384);
    }

    /// A TLS handshake in memory between `server` and a client that trusts exactly `cert`,
    /// limited to `versions`; the protocol version the client negotiated.
    fn handshake(
        cert: &CertDer,
        server: ServerConfig,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<rustls::ProtocolVersion, rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone())?;
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls_graviola::default_provider(),
        ))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls_pki_types::ServerName::try_from("ferritewrt.lan").unwrap();
        let mut client =
            rustls::Connection::from(rustls::ClientConnection::new(Arc::new(client), name)?);
        let mut server = rustls::Connection::from(rustls::ServerConnection::new(Arc::new(server))?);
        // A handshake takes a few flights; a bound turns a stall into a failure, not a hang.
        for _ in 0..10 {
            if !(client.is_handshaking() || server.is_handshaking()) {
                return client
                    .protocol_version()
                    .ok_or_else(|| rustls::Error::General("no protocol version".into()));
            }
            transfer(&mut client, &mut server)?;
            transfer(&mut server, &mut client)?;
        }
        Err(rustls::Error::General("handshake did not complete".into()))
    }

    /// Move every pending TLS record from `from` to `to` and let `to` process them.
    fn transfer(
        from: &mut rustls::Connection,
        to: &mut rustls::Connection,
    ) -> Result<(), rustls::Error> {
        let mut bytes = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut bytes).unwrap();
        }
        let mut pending = bytes.as_slice();
        while !pending.is_empty() {
            to.read_tls(&mut pending).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    #[test]
    fn a_certificate_from_an_earlier_release_is_kept_and_still_serves() {
        use p256::elliptic_curve::Generate as _;
        use p256::pkcs8::EncodePrivateKey as _;
        use x509_cert::der::oid::db::rfc5912::SECP_256_R_1;
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join(CERT_FILE), dir.path().join(KEY_FILE));

        // What an earlier release generated: a P-256 key, the certificate signed with
        // ECDSA and SHA-256, both stored as PEM.
        let old_key = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let spki = SubjectPublicKeyInfoOwned::from_key(old_key.verifying_key()).unwrap();
        let old_cert = certificate_builder(spki, &[])
            .unwrap()
            .build::<_, p256::ecdsa::DerSignature>(&old_key)
            .unwrap();
        let cert_pem = old_cert.to_pem(LineEnding::LF).unwrap();
        let key_pem = old_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        persist(&key_path, key_pem.as_bytes(), 0o600).unwrap();
        persist(&cert_path, cert_pem.as_bytes(), 0o644).unwrap();

        // Loaded as it is: same certificate, neither file rewritten.
        let (cert, key) = ensure_cert(dir.path(), &[]).unwrap();
        assert_eq!(cert.as_ref(), old_cert.to_der().unwrap().as_slice());
        assert_eq!(curve_of(&cert), SECP_256_R_1);
        assert_eq!(fs::read_to_string(&cert_path).unwrap(), cert_pem);
        assert_eq!(fs::read_to_string(&key_path).unwrap(), *key_pem);

        // And it still serves, over TLS 1.3 and TLS 1.2.
        for (version, negotiated) in [
            (&rustls::version::TLS13, rustls::ProtocolVersion::TLSv1_3),
            (&rustls::version::TLS12, rustls::ProtocolVersion::TLSv1_2),
        ] {
            let config = server_config(cert.clone(), key.clone_key()).unwrap();
            assert_eq!(handshake(&cert, config, &[version]).unwrap(), negotiated);
        }
    }

    #[test]
    fn corrupt_files_are_an_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(KEY_FILE), "garbage").unwrap();
        fs::write(dir.path().join(CERT_FILE), "garbage").unwrap();
        assert!(matches!(
            ensure_cert(dir.path(), &[]),
            Err(TlsError::Crypto(_))
        ));
    }

    #[test]
    fn a_key_file_without_a_private_key_block_is_an_error_that_names_it() {
        let dir = tempfile::tempdir().unwrap();
        ensure_cert(dir.path(), &[]).unwrap();
        let key_path = dir.path().join(KEY_FILE);
        // A plausible mix-up: the certificate stored as the key.
        let cert_pem = fs::read(dir.path().join(CERT_FILE)).unwrap();
        persist(&key_path, &cert_pem, 0o600).unwrap();
        let err = ensure_cert(dir.path(), &[]).unwrap_err();
        let path = key_path.display().to_string();
        assert!(
            matches!(err, TlsError::Crypto(ref msg) if msg.contains(&path)),
            "{err:?} must be a Crypto error naming {path}"
        );
    }

    #[test]
    fn a_private_key_block_that_is_not_a_key_is_refused_by_server_config() {
        let dir = tempfile::tempdir().unwrap();
        ensure_cert(dir.path(), &[]).unwrap();
        // Valid PEM, but the DER inside ("not a key") is no PKCS#8 key.
        let not_a_key = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n";
        persist(&dir.path().join(KEY_FILE), not_a_key.as_bytes(), 0o600).unwrap();
        let (cert, key) = ensure_cert(dir.path(), &[]).unwrap();
        assert!(matches!(server_config(cert, key), Err(TlsError::Rustls(_))));
    }
}
