use crate::{ErrorCode, OsiError, Result, canonical::canonical_sha256};
use jsonschema::{Draft, Validator, error::ValidationErrorKind};
use serde_json::Value;
use std::{collections::HashMap, sync::LazyLock};

pub fn compile(schema: &Value) -> Result<Validator> {
    // The dependency is built without file/HTTP resolvers. Never hydrate remote schemas.
    jsonschema::options()
        .with_draft(Draft::Draft202012)
        .should_validate_formats(true)
        .build(schema)
        .map_err(|_| OsiError::invalid("Invalid or unresolved schema"))
}

macro_rules! contracts {
    ($($name:ident => $file:literal),*) => {$(
        pub static $name: LazyLock<Validator>=LazyLock::new(||{
            let spec: Value=serde_json::from_str(include_str!(concat!("../../../schemas/",$file,".schema.json"))).expect("embedded JSON");
            compile(&spec).expect("embedded Draft 2020-12 schema")
        });
    )*};
}
contracts!(APP=>"osi-app.v2",REGISTRY=>"registry.v2",DESIGN=>"design.v1",HANDOFF=>"handoff.v2",ENVELOPE=>"envelope.v1",RECIPE=>"osi-yaml.v1",ERROR=>"error.v1");

pub fn validate_contract(schema: &Validator, value: &Value) -> Result<()> {
    if !schema.is_valid(value) {
        return Err(OsiError::invalid("Document violates OSI schema"));
    }
    Ok(())
}

pub fn did_you_mean<'a>(key: &str, names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut hits = Vec::new();
    if key.len() > 512 {
        return hits;
    }
    let mut ranked: Vec<_> = names
        .into_iter()
        .filter(|s| s.len() <= 512)
        .map(|s| (strsim::damerau_levenshtein(key, s), s))
        .filter(|(d, _)| *d <= 3)
        .collect();
    ranked.sort_unstable();
    hits.extend(ranked.into_iter().map(|(_, s)| s.to_owned()));
    hits
}

pub fn closed_schema(schema: &Value) -> Result<Validator> {
    fn check(s: &Value) -> Result<()> {
        if (s["type"] == "object"
            || s.get("properties").is_some()
            || s["type"]
                .as_array()
                .is_some_and(|a| a.iter().any(|t| t == "object")))
            && s["additionalProperties"] != false
        {
            return Err(OsiError::invalid("Object schemas must be closed"));
        }
        for name in [
            "properties",
            "patternProperties",
            "$defs",
            "definitions",
            "dependentSchemas",
        ] {
            if let Some(props) = s[name].as_object() {
                for child in props.values() {
                    check(child)?;
                }
            }
        }
        for name in ["allOf", "oneOf", "anyOf", "prefixItems"] {
            if let Some(list) = s[name].as_array() {
                for child in list {
                    check(child)?;
                }
            }
        }
        for name in ["items", "contains", "if", "then", "else", "not"] {
            if let Some(child) = s.get(name) {
                check(child)?;
            }
        }
        Ok(())
    }
    if schema["type"] != "object" {
        return Err(OsiError::invalid("Expected object schema"));
    }
    check(schema)?;
    compile(schema)
}

/// An error plus where it happened. Argument values are left out of the location, so retrying the
/// same mistake with a different value is still the same failure.
type Located = (OsiError, Vec<String>);

/// Name the argument from the trusted schema, never from the caller's input.
fn argument_name(schema_path: &str) -> Option<&str> {
    let mut parts = schema_path.rsplit('/');
    let mut name = parts.next()?;
    for part in parts {
        if part == "properties" {
            return Some(name);
        }
        name = part;
    }
    None
}

fn with_name(code: ErrorCode, message: &'static str, name: Option<&str>) -> OsiError {
    let mut e = OsiError::new(code, message);
    if let Some(name) = name {
        e.message = format!("{message}: {name}");
    }
    e
}

fn unknown_argument(schema: &Value, args: &Value, at: &str, parent: &str, key: &str) -> OsiError {
    let mut e = OsiError::new(ErrorCode::UnknownArgument, "Unrecognized argument");
    let Some(props) = schema
        .pointer(parent)
        .and_then(|s| s["properties"].as_object())
    else {
        return e;
    };
    e.did_you_mean = did_you_mean(key, props.keys().map(String::as_str));
    if let [target] = e.did_you_mean.as_slice() {
        // A short name can be within three edits of anything. Only offer a rewrite when at least
        // half of the name already matches.
        let close = 2 * strsim::damerau_levenshtein(key, target)
            <= key.chars().count().max(target.chars().count());
        let mut fixed = args.clone();
        if let Some(map) = fixed.pointer_mut(at).and_then(Value::as_object_mut) {
            if close && !map.contains_key(target) {
                if let Some(value) = map.remove(key) {
                    map.insert(target.clone(), value);
                    e.corrected_args = Some(Box::new(fixed));
                }
            }
        }
    }
    e
}

fn check_args(schema: &Value, args: &Value) -> std::result::Result<(), Located> {
    let validator = closed_schema(schema).map_err(|e| (e, vec![]))?;
    let mut missing = None;
    let mut invalid = None;
    let mut places = Vec::new();
    for err in validator.iter_errors(args) {
        let at = err.instance_path().to_string();
        let rule = err.schema_path().to_string();
        match err.kind() {
            ValidationErrorKind::AdditionalProperties { unexpected } => {
                let parent = rule.strip_suffix("/additionalProperties").unwrap_or("");
                let mut e = OsiError::new(ErrorCode::UnknownArgument, "Unrecognized argument");
                if let Some(key) = unexpected.first() {
                    e = unknown_argument(schema, args, &at, parent, key);
                }
                if unexpected.len() > 1 {
                    e.corrected_args = None;
                }
                let mut place = vec![rule, at];
                place.extend(unexpected.iter().cloned());
                return Err((e, place));
            }
            ValidationErrorKind::Required { property } => {
                missing.get_or_insert_with(|| {
                    with_name(
                        ErrorCode::MissingRequiredArgument,
                        "Required argument missing",
                        property.as_str(),
                    )
                });
                places.push(format!("{rule} {at} {property}"));
            }
            _ => {
                invalid.get_or_insert_with(|| {
                    with_name(
                        ErrorCode::InvalidArgument,
                        "Argument failed validation",
                        argument_name(&rule),
                    )
                });
                places.push(format!("{rule} {at}"));
            }
        }
    }
    places.sort_unstable();
    missing.or(invalid).map_or(Ok(()), |e| Err((e, places)))
}

pub fn validate_args(schema: &Value, args: &Value) -> Result<()> {
    check_args(schema, args).map_err(|(e, _)| e)
}

struct Strike {
    signature: String,
    count: u8,
    from_schema: bool,
}

/// Counts identical consecutive failures per `(session, app, tool)`. The third one becomes
/// `STOP_AND_ASK`.
#[derive(Default)]
pub struct StrikeTracker {
    last: HashMap<(String, String, String), Strike>,
}
fn key(session: &str, app: &str, tool: &str) -> (String, String, String) {
    (session.to_owned(), app.to_owned(), tool.to_owned())
}
impl StrikeTracker {
    /// Validate arguments and count schema failures.
    pub fn validate(
        &mut self,
        session: &str,
        app: &str,
        tool: &str,
        schema: &Value,
        args: &Value,
    ) -> Result<()> {
        let key = key(session, app, tool);
        match check_args(schema, args) {
            Ok(()) => {
                // Valid arguments do not clear a policy failure, which happens later in the call.
                if self.last.get(&key).is_some_and(|s| s.from_schema) {
                    self.last.remove(&key);
                }
                Ok(())
            }
            Err((e, place)) => Err(self.strike(key, e, place, true)),
        }
    }
    /// Count a failure found after validation, such as `CALIBRATION_REFUSED`.
    pub fn record_failure(
        &mut self,
        session: &str,
        app: &str,
        tool: &str,
        error: OsiError,
    ) -> OsiError {
        self.strike(key(session, app, tool), error, vec![], false)
    }
    /// Call once the whole tool call has succeeded.
    pub fn record_success(&mut self, session: &str, app: &str, tool: &str) {
        self.last.remove(&key(session, app, tool));
    }
    fn strike(
        &mut self,
        key: (String, String, String),
        mut error: OsiError,
        place: Vec<String>,
        from_schema: bool,
    ) -> OsiError {
        let signature = match canonical_sha256(&(error.code, &error.message, place)) {
            Ok(signature) => signature,
            Err(e) => return e,
        };
        let strike = self.last.entry(key).or_insert(Strike {
            signature: String::new(),
            count: 0,
            from_schema,
        });
        if strike.signature != signature {
            *strike = Strike {
                signature,
                count: 0,
                from_schema,
            };
        }
        strike.count = (strike.count + 1).min(3);
        if strike.count == 3 {
            error = OsiError::new(
                ErrorCode::StopAndAsk,
                "Stop retrying and ask the user for clarification",
            );
        }
        error.strike_count = Some(strike.count);
        error
    }
}
