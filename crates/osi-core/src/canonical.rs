use crate::{OsiError, Result};
use serde::Serialize;
use serde_value::Value;
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn finite(v: &Value) -> bool {
    match v {
        Value::F32(f) => f.is_finite(),
        Value::F64(f) => f.is_finite(),
        Value::Seq(a) => a.iter().all(finite),
        Value::Map(o) => o.iter().all(|(k, v)| finite(k) && finite(v)),
        Value::Option(Some(v)) | Value::Newtype(v) => finite(v),
        _ => true,
    }
}

/// Pass original typed values. serde_json::Value has already lost any NaN converted to null.
pub fn canonical_json<T: Serialize + ?Sized>(input: &T) -> Result<String> {
    // serde_json's compound serializers can coerce nested non-finite values to null.
    let tree = serde_value::to_value(input).map_err(|_| OsiError::invalid("Non-JSON input"))?;
    if !finite(&tree) {
        return Err(OsiError::invalid("Non-finite number"));
    }
    Ok(serde_json_canonicalizer::to_string(&tree)?)
}
pub fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(data))
}
pub fn canonical_sha256<T: Serialize + ?Sized>(data: &T) -> Result<String> {
    Ok(sha256_hex(canonical_json(data)?))
}
pub fn uuid_v7() -> String {
    uuid::Uuid::now_v7().to_string()
}
pub fn now_iso() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("UTC fits RFC 3339")
}
pub(crate) fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
