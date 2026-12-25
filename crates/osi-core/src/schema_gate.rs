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
    const OWN_OBJECT_KEYWORDS: &[&str] = &[
        "properties",
        "patternProperties",
        "additionalProperties",
        "unevaluatedProperties",
    ];
    const REFINEMENT_OBJECT_KEYWORDS: &[&str] = &[
        "required",
        "minProperties",
        "maxProperties",
        "dependentRequired",
        "dependentSchemas",
        "propertyNames",
    ];
    const CONSTRAINT_KEYWORDS: &[&str] = &[
        "type",
        "properties",
        "patternProperties",
        "enum",
        "const",
        "$ref",
        "oneOf",
        "anyOf",
        "allOf",
        "not",
    ];

    fn check(
        s: &Value,
        require_constraint: bool,
        in_closed_object_combinator: bool,
    ) -> Result<()> {
        let Some(obj) = s.as_object() else {
            return Err(OsiError::invalid("Object schemas must be closed"));
        };
        let has_base_constraint = CONSTRAINT_KEYWORDS.iter().any(|k| obj.contains_key(*k));
        let has_refinement_kw = REFINEMENT_OBJECT_KEYWORDS
            .iter()
            .any(|k| obj.contains_key(*k));
        if require_constraint
            && !has_base_constraint
            && !(in_closed_object_combinator && has_refinement_kw)
        {
            return Err(OsiError::invalid("Untyped wildcard schemas are not allowed"));
        }
        let defines_own_object = s["type"] == "object"
            || s["type"]
                .as_array()
                .is_some_and(|a| a.iter().any(|t| t == "object"))
            || OWN_OBJECT_KEYWORDS.iter().any(|k| obj.contains_key(*k));
        if (defines_own_object || (has_refinement_kw && !in_closed_object_combinator))
            && s["additionalProperties"] != false
        {
            return Err(OsiError::invalid("Object schemas must be closed"));
        }
        let self_closed =
            (defines_own_object && s["additionalProperties"] == false) || in_closed_object_combinator;

        for (name, must_constrain, same_instance) in [
            ("properties", true, false),
            ("dependentSchemas", true, self_closed),
            ("patternProperties", false, false),
            ("$defs", false, false),
            ("definitions", false, false),
        ] {
            if let Some(props) = s[name].as_object() {
                for child in props.values() {
                    check(child, must_constrain, same_instance)?;
                }
            }
        }
        for (name, same_instance) in [
            ("allOf", self_closed),
            ("oneOf", self_closed),
            ("anyOf", self_closed),
            ("prefixItems", false),
        ] {
            if let Some(list) = s[name].as_array() {
                for child in list {
                    check(child, true, same_instance)?;
                }
            }
        }
        for (name, same_instance) in [
            ("items", false),
            ("contains", false),
            ("if", self_closed),
            ("then", self_closed),
            ("else", self_closed),
            ("not", self_closed),
            ("propertyNames", false),
            ("unevaluatedItems", false),
            ("unevaluatedProperties", false),
        ] {
            if let Some(child) = s.get(name) {
                if !child.is_boolean() || name != "unevaluatedProperties" {
                    check(child, name != "propertyNames", same_instance)?;
                }
            }
        }
        if let Some(ap) = obj.get("additionalProperties") {
            if !ap.is_boolean() {
                check(ap, true, false)?;
            }
        }
        Ok(())
    }
    if schema["type"] != "object" {
        return Err(OsiError::invalid("Expected object schema"));
    }
    check(schema, true, false)?;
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
    last_code: ErrorCode,
    last_args_sha256: Option<String>,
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
                // Valid arguments do not clear a policy failure, which happens later in the call,
                // and never auto-clear an already tripped 3-strike schema loop on dryRun probes.
                if self.last.get(&key).is_some_and(|s| s.from_schema && s.count < 3) {
                    self.last.remove(&key);
                }
                Ok(())
            }
            Err((e, place)) => Err(self.strike(key, e, place, true, Some(args))),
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
        self.record_failure_with_args(session, app, tool, None, error)
    }
    /// Count a post-validation failure while recording the canonical digest of the failing arguments.
    pub fn record_failure_with_args(
        &mut self,
        session: &str,
        app: &str,
        tool: &str,
        args: Option<&Value>,
        error: OsiError,
    ) -> OsiError {
        self.strike(key(session, app, tool), error, vec![], false, args)
    }
    /// True when a `dryRun: true` call may reset an active strike: never after 3 strikes (`STOP_AND_ASK`),
    /// never when repeating the exact same failing arguments, and never when calibration is still refused.
    pub fn can_clear_on_dry_run(
        &self,
        session: &str,
        app: &str,
        tool: &str,
        args: &Value,
        missing_calibration: bool,
    ) -> bool {
        let Some(strike) = self.last.get(&key(session, app, tool)) else {
            return true;
        };
        if strike.count >= 3 {
            return false;
        }
        if missing_calibration && strike.last_code == ErrorCode::CalibrationRefused {
            return false;
        }
        if let (Some(prev_sha), Ok(cur_sha)) = (&strike.last_args_sha256, canonical_sha256(args)) {
            if prev_sha == &cur_sha {
                return false;
            }
        }
        true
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
        args: Option<&Value>,
    ) -> OsiError {
        let orig_code = error.code;
        let args_sha = args.and_then(|a| canonical_sha256(a).ok());
        let signature = match canonical_sha256(&(error.code, &error.message, place)) {
            Ok(signature) => signature,
            Err(e) => return e,
        };
        let strike = self.last.entry(key).or_insert(Strike {
            signature: String::new(),
            count: 0,
            from_schema,
            last_code: orig_code,
            last_args_sha256: None,
        });
        if strike.signature != signature {
            *strike = Strike {
                signature,
                count: 0,
                from_schema,
                last_code: orig_code,
                last_args_sha256: None,
            };
        }
        strike.last_code = orig_code;
        if args_sha.is_some() {
            strike.last_args_sha256 = args_sha;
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
