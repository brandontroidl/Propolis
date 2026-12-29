//! Mints a private CA, a gateway server cert, and a per-collector client cert with
//! `rcgen`, isolated in its own crate so `rcgen` never enters the daemon dependency
//! trees (the gateway and shipper only ever load PEMs `provision` already wrote). Also mints
//! per-sensor self-signed TLS leaves (`provision_sensor_tls`) for the honeypot sensors' own TLS
//! listeners.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, IsCa, Issuer, KeyIdMethod, KeyPair, RevokedCertParams, SerialNumber,
};

#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    #[error("collector id is not a safe filename component: {0:?}")]
    InvalidCollectorId(String),
    #[error("collector id {0:?} would overwrite a CA or gateway file; choose another")]
    ReservedCollectorId(String),
    #[error("collector id {0:?} is listed more than once")]
    DuplicateCollectorId(String),
    #[error("at least one collector id is required")]
    NoCollectors,
    #[error(
        "{0} already holds a CA; use --add-collector to issue under it (a new CA would cut off every collector)"
    )]
    CaExists(PathBuf),
    #[error(
        "{0} holds no usable CA (ca.crt and its ca.key); a CA made before the key was kept cannot be extended"
    )]
    NoCa(PathBuf),
    #[error("collector {0:?} already has a certificate here; revoke it first to replace it")]
    CollectorExists(String),
    #[error("collector {0:?} has no certificate here to revoke")]
    UnknownCollector(String),
    #[error("cannot read a certificate: {0}")]
    Certificate(#[from] collector_wire::tls::TlsError),
    #[error("sensor name is not a safe filename component: {0:?}")]
    InvalidSensorName(String),
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("failed to write {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Writes through a newly-created file in the destination directory, then atomically renames it
/// into place. On Unix the requested mode is applied when the inode is created, so a private key
/// is never briefly visible with the process's ordinary (often `0644`) creation mode. The rename
/// also replaces a pre-existing symlink itself instead of following it to an attacker-chosen file.
fn write(path: PathBuf, contents: impl AsRef<[u8]>, mode: u32) -> Result<(), ProvisionError> {
    let parent = path
        .parent()
        .expect("provisioned paths always have a parent");
    let temp_id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".provision-certs.{}.{}.tmp",
        std::process::id(),
        temp_id
    ));

    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }

        let mut file = options.open(&temp_path)?;
        file.write_all(contents.as_ref())?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&temp_path, &path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if let Err(source) = result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(ProvisionError::Io { path, source });
    }
    Ok(())
}

fn is_safe_path_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\\')
        && !value.chars().any(char::is_control)
}

/// Where a revoked collector's certificate is kept, under the CA's directory. The revocation list
/// is rebuilt from these files, so they are the record of what was revoked.
const REVOKED_DIR: &str = "revoked";

/// Mint a private CA, a gateway server leaf (SAN = `gateway_dns`), and a collector
/// client leaf (CN = `collector_id`) signed by that CA, writing the PEM files
/// into `out`. Key files (`ca.key`, `gateway.key`, `<collector_id>.key`) are written `0600`.
pub fn provision(out: &Path, gateway_dns: &str, collector_id: &str) -> Result<(), ProvisionError> {
    provision_collectors(out, gateway_dns, &[collector_id])
}

/// Like [`provision`], for a fleet: one CA and one gateway leaf, then a client leaf for each id in
/// `collector_ids`, and an empty revocation list. The CA's key is kept in `out` as `ca.key` so that
/// [`add_collectors`] and [`revoke_collectors`] can work later without touching any other host;
/// whoever reads it can enrol a collector, so it stays with `out` and is never installed anywhere.
/// Refuses a directory that already holds a CA key. Every id is checked before the first file is
/// written, so a bad id leaves `out` untouched.
pub fn provision_collectors(
    out: &Path,
    gateway_dns: &str,
    collector_ids: &[&str],
) -> Result<(), ProvisionError> {
    check_collector_ids(collector_ids)?;
    if out.join("ca.key").exists() {
        return Err(ProvisionError::CaExists(out.to_path_buf()));
    }

    let ca_key = KeyPair::generate()?;
    let ca_params = ca_params()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    write(out.join("ca.crt"), ca_cert.pem(), 0o644)?;
    write(out.join("ca.key"), ca_key.serialize_pem(), 0o600)?;

    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let gateway_key = KeyPair::generate()?;
    let mut gateway_params = CertificateParams::new(vec![gateway_dns.to_string()])?;
    gateway_params.distinguished_name = DistinguishedName::new();
    gateway_params
        .distinguished_name
        .push(DnType::CommonName, gateway_dns);
    let gateway_cert = gateway_params.signed_by(&gateway_key, &issuer)?;
    write(out.join("gateway.crt"), gateway_cert.pem(), 0o644)?;
    let gateway_key_path = out.join("gateway.key");
    write(gateway_key_path, gateway_key.serialize_pem(), 0o600)?;

    for collector_id in collector_ids {
        issue_collector(out, collector_id, &issuer)?;
    }
    write_crl(out, &issuer)
}

/// Issue a client certificate for each id under the CA already in `out`. No other file changes, so
/// no other host is touched. Nothing is written if any id is bad or already has a certificate.
pub fn add_collectors(out: &Path, collector_ids: &[&str]) -> Result<(), ProvisionError> {
    check_collector_ids(collector_ids)?;
    let ca_key = load_ca_key(out)?;
    for id in collector_ids {
        if out.join(format!("{id}.crt")).exists() {
            return Err(ProvisionError::CollectorExists((*id).to_string()));
        }
    }
    let ca_params = ca_params()?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    for id in collector_ids {
        issue_collector(out, id, &issuer)?;
    }
    Ok(())
}

/// Revoke each id's certificate and rewrite `ca.crl`, the one file the gateway needs. The
/// certificate moves to `revoked/` and its key is deleted, so the same id can be issued again
/// with [`add_collectors`] and keeps its place in the control plane's configuration.
///
/// The certificate is filed and the list rewritten before the originals go: a run that stops part
/// way can be repeated for the ids still there, and never drops a certificate it did not list.
pub fn revoke_collectors(out: &Path, collector_ids: &[&str]) -> Result<(), ProvisionError> {
    check_collector_ids(collector_ids)?;
    let ca_key = load_ca_key(out)?;
    let mut certs = Vec::with_capacity(collector_ids.len());
    for id in collector_ids {
        let pem = std::fs::read(out.join(format!("{id}.crt")))
            .map_err(|_| ProvisionError::UnknownCollector((*id).to_string()))?;
        let serial = collector_wire::tls::certificate_serial(&pem)?;
        let hex: String = serial.iter().map(|b| format!("{b:02x}")).collect();
        certs.push((format!("{id}-{hex}.crt"), pem));
    }
    let revoked = out.join(REVOKED_DIR);
    std::fs::create_dir_all(&revoked).map_err(|source| ProvisionError::Io {
        path: revoked.clone(),
        source,
    })?;
    for (name, pem) in &certs {
        write(revoked.join(name), pem, 0o644)?;
    }
    let ca_params = ca_params()?;
    write_crl(out, &Issuer::from_params(&ca_params, &ca_key))?;
    for id in collector_ids {
        for path in [out.join(format!("{id}.key")), out.join(format!("{id}.crt"))] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(ProvisionError::Io { path, source }),
            }
        }
    }
    Ok(())
}

fn check_collector_ids(collector_ids: &[&str]) -> Result<(), ProvisionError> {
    if collector_ids.is_empty() {
        return Err(ProvisionError::NoCollectors);
    }
    for (i, id) in collector_ids.iter().enumerate() {
        if !is_safe_path_component(id) {
            return Err(ProvisionError::InvalidCollectorId((*id).to_string()));
        }
        // `<id>.crt` / `<id>.key` must not land on the CA's or the gateway's own files.
        if matches!(*id, "ca" | "gateway") {
            return Err(ProvisionError::ReservedCollectorId((*id).to_string()));
        }
        if collector_ids[..i].contains(id) {
            return Err(ProvisionError::DuplicateCollectorId((*id).to_string()));
        }
    }
    Ok(())
}

/// The CA's parameters. Fixed, so the CA can be rebuilt as an issuer from its key alone: only the
/// name and the key identifier (derived from the key) go into what it signs.
fn ca_params() -> Result<CertificateParams, ProvisionError> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "propolis collector CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    Ok(params)
}

/// The CA key in `out`, checked to be the one `ca.crt` was made with: signing with any other would
/// issue certificates the gateway refuses.
fn load_ca_key(out: &Path) -> Result<KeyPair, ProvisionError> {
    let missing = || ProvisionError::NoCa(out.to_path_buf());
    let crt = std::fs::read(out.join("ca.crt")).map_err(|_| missing())?;
    let key = std::fs::read_to_string(out.join("ca.key")).map_err(|_| missing())?;
    collector_wire::tls::server_config(&crt, &crt, key.as_bytes()).map_err(|_| missing())?;
    Ok(KeyPair::from_pem(&key)?)
}

fn issue_collector(
    out: &Path,
    collector_id: &str,
    issuer: &Issuer<'_, &KeyPair>,
) -> Result<(), ProvisionError> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, collector_id);
    let cert = params.signed_by(&key, issuer)?;
    write(out.join(format!("{collector_id}.crt")), cert.pem(), 0o644)?;
    write(
        out.join(format!("{collector_id}.key")),
        key.serialize_pem(),
        0o600,
    )
}

/// Rewrite `ca.crl` to name every certificate under `revoked/`.
fn write_crl(out: &Path, issuer: &Issuer<'_, &KeyPair>) -> Result<(), ProvisionError> {
    let dir = out.join(REVOKED_DIR);
    let io = |source| ProvisionError::Io {
        path: dir.clone(),
        source,
    };
    // The certificates never expire, so neither does the list; the gateway does not read the dates.
    let (from, until) = (
        rcgen::date_time_ymd(1975, 1, 1),
        rcgen::date_time_ymd(4096, 1, 1),
    );
    let mut revoked_certs = Vec::new();
    match std::fs::read_dir(&dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry.map_err(io)?.path();
                if path.extension().is_none_or(|e| e != "crt") {
                    continue;
                }
                let serial =
                    collector_wire::tls::certificate_serial(&std::fs::read(&path).map_err(io)?)?;
                revoked_certs.push(RevokedCertParams {
                    serial_number: SerialNumber::from(serial),
                    revocation_time: from,
                    reason_code: None,
                    invalidity_date: None,
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    let crl = CertificateRevocationListParams {
        this_update: from,
        next_update: until,
        crl_number: SerialNumber::from(revoked_certs.len() as u64 + 1),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)?;
    write(out.join("ca.crl"), crl.pem()?, 0o644)
}

/// Common name and only SAN of every per-sensor self-signed certificate. Fixed on purpose: a
/// deploy-host name here would fingerprint the box to anyone who scans the TLS port, and an
/// operator who wants a real name supplies a real certificate (kept untouched, see below).
pub const SENSOR_TLS_COMMON_NAME: &str = "localhost";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorTlsOutcome {
    /// A new key and self-signed certificate were written.
    Minted,
    /// Both files already existed and were left untouched.
    Kept,
}

/// Mint a self-signed leaf for one sensor into `out` as `<sensor>.crt` (0644) and `<sensor>.key`
/// (0600), unless BOTH already exist (an earlier mint or an operator-supplied real certificate),
/// in which case neither is touched. `out` must already exist (deploy/provision.sh owns its mode).
/// Existence is judged by `std::fs::metadata` (follows symlinks) being a non-empty regular file, so
/// an operator's symlink to a real certificate counts as present and is never replaced.
/// If only one of the pair is present (an interrupted mint), the stray is removed first so a new
/// pair is never mixed with an old half: a mismatched pair would make the sensor refuse to start
/// and a re-run would then skip it forever. The certificate is written before the key.
pub fn provision_sensor_tls(out: &Path, sensor: &str) -> Result<SensorTlsOutcome, ProvisionError> {
    if !is_safe_path_component(sensor) {
        return Err(ProvisionError::InvalidSensorName(sensor.to_string()));
    }
    let crt_path = out.join(format!("{sensor}.crt"));
    let key_path = out.join(format!("{sensor}.key"));
    let present = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() > 0);
    if present(&crt_path) && present(&key_path) {
        return Ok(SensorTlsOutcome::Kept);
    }
    for stray in [&crt_path, &key_path] {
        match std::fs::remove_file(stray) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ProvisionError::Io {
                    path: stray.clone(),
                    source,
                });
            }
        }
    }
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec![SENSOR_TLS_COMMON_NAME.to_string()])?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, SENSOR_TLS_COMMON_NAME);
    let cert = params.self_signed(&key)?;
    write(crt_path, cert.pem(), 0o644)?;
    write(key_path, key.serialize_pem(), 0o600)?;
    Ok(SensorTlsOutcome::Minted)
}
