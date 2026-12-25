//! `osi.yaml` v1: strict parser, DAG checks and the CLI / Python / SLURM compiler.
//!
//! 1. [`parse_recipe`] is the draft check: YAML, schema, references, cycles and paths.
//! 2. [`Recipe::plan`] resolves every step against the installed packs.
//! 3. [`Recipe::check_locked`] compares native recipes with their recorded SHA-256.
//! 4. [`Recipe::compile`] runs all of the above and writes scripts.
//!
//! Compiled scripts only call `openscienceinfra recipe run --step=<id>`, so each step still goes
//! through the broker, the privacy shield and the attempt ledger.
use crate::{
    ErrorCode, OsiError, Result,
    canonical::sha256_hex,
    manifest::AppManifest,
    schema_gate::{RECIPE, did_you_mean, validate_args, validate_contract},
    vault::{Vault, read_regular_nofollow, validate_relative_name},
};
use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle, StrInput};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Write,
    sync::LazyLock,
};

/// File name of the recipe inside a project.
pub const RECIPE_FILE: &str = "osi.yaml";
const MAX_BYTES: usize = 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub osi: u64,
    pub project: Project,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<String>,
    pub engines: BTreeMap<String, String>,
    pub inputs: BTreeMap<String, Input>,
    pub steps: Vec<Step>,
    pub outputs: Vec<String>,
    #[serde(skip)]
    source_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: String,
    pub title: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    #[serde(rename = "type")]
    pub kind: String,
    pub refs: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub id: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreach: Option<String>,
    #[serde(rename = "in")]
    pub inputs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<Native>,
    #[serde(default, rename = "with", skip_serializing_if = "Map::is_empty")]
    pub params: Map<String, Value>,
    pub out: BTreeMap<String, String>,
    #[serde(default, rename = "where")]
    pub place: Place,
    #[serde(default)]
    pub resources: Resources,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Native {
    pub path: String,
    pub sha256: Option<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    #[default]
    Any,
    Desktop,
}
/// Scheduler hints. Missing values are left to the cluster's defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_min: Option<u32>,
}

/// Where a step input comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "from")]
pub enum Reference {
    Input { name: String },
    Samples,
    Step { step: String, port: String },
}

fn at(step: &str, code: ErrorCode, message: &'static str) -> OsiError {
    // Step IDs have passed the schema pattern, so they are safe to show.
    let mut e = OsiError::new(code, message);
    e.message = format!("Step {step}: {message}");
    e
}

// ---- YAML -------------------------------------------------------------------------------------

fn yaml_error(line: usize, message: &str) -> OsiError {
    let mut e = OsiError::invalid("Invalid recipe YAML");
    e.message = format!("{RECIPE_FILE} line {line}: {message}");
    e
}

/// Plain scalars only. YAML 1.1 and 1.2 read `NO`, `007`, `1E5`, `12:30` and `1_000` differently,
/// so an ID would change with the parser. Those must be quoted.
fn plain_scalar(text: &str) -> std::result::Result<Value, &'static str> {
    static INTEGER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[-+]?(0|[1-9][0-9]*)$").unwrap());
    static FLOAT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[-+]?(0|[1-9][0-9]*)\.[0-9]+([eE][-+][0-9]+)?$").unwrap());
    static AMBIGUOUS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(?:(?i:y|n|yes|no|on|off)|=|<<",
            r"|[-+]?[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][-+]?[0-9]+)?",
            r"|[-+]?\.[0-9_]+(?:[eE][-+]?[0-9]+)?",
            r"|[-+]?0[xXoObB][0-9a-fA-F_]+",
            r"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?",
            r"|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt ].*)?",
            r"|[-+]?\.(?i:inf)|\.(?i:nan))$"
        ))
        .unwrap()
    });
    Ok(match text {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ if INTEGER.is_match(text) => {
            let digits = text.strip_prefix('+').unwrap_or(text);
            let number = digits
                .parse::<i64>()
                .map(Number::from)
                .or_else(|_| digits.parse::<u64>().map(Number::from));
            Value::Number(number.map_err(|_| "integer out of range")?)
        }
        _ if FLOAT.is_match(text) => {
            let number = text.parse().ok().and_then(Number::from_f64);
            Value::Number(number.ok_or("number out of range")?)
        }
        _ if AMBIGUOUS.is_match(text) => {
            return Err("ambiguous value; quote text, or write a number as 0.5 or 1.0e-5");
        }
        _ => Value::String(text.to_owned()),
    })
}

struct Reader<'a> {
    parser: Parser<'a, StrInput<'a>>,
    line: usize,
}
impl<'a> Reader<'a> {
    fn next(&mut self) -> Result<Event<'a>> {
        match self.parser.next_event() {
            Some(Ok((event, span))) => {
                self.line = span.start.line();
                Ok(event)
            }
            Some(Err(e)) => Err(yaml_error(e.marker().line(), "syntax error")),
            None => Err(self.fail("unexpected end")),
        }
    }
    fn fail(&self, message: &str) -> OsiError {
        yaml_error(self.line, message)
    }
    fn value(&mut self, event: Event<'a>, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(self.fail("nested too deeply"));
        }
        match event {
            Event::Scalar(text, style, 0, None) => {
                if style == ScalarStyle::Plain {
                    plain_scalar(&text).map_err(|message| self.fail(message))
                } else {
                    Ok(Value::String(text.into_owned()))
                }
            }
            Event::SequenceStart(0, None) => {
                let mut items = Vec::new();
                loop {
                    match self.next()? {
                        Event::SequenceEnd => return Ok(Value::Array(items)),
                        event => items.push(self.value(event, depth + 1)?),
                    }
                }
            }
            Event::MappingStart(0, None) => {
                let mut map = Map::new();
                loop {
                    let key = match self.next()? {
                        Event::MappingEnd => return Ok(Value::Object(map)),
                        event => self.value(event, depth + 1)?,
                    };
                    let Value::String(key) = key else {
                        return Err(self.fail("keys must be text; quote this key"));
                    };
                    let event = self.next()?;
                    let value = self.value(event, depth + 1)?;
                    if map.insert(key, value).is_some() {
                        return Err(self.fail("duplicate key"));
                    }
                }
            }
            _ => Err(self.fail("anchors, aliases and tags are not allowed")),
        }
    }
}

fn read_yaml(text: &str) -> Result<Value> {
    if text.len() > MAX_BYTES {
        return Err(OsiError::invalid("Recipe is larger than 1 MiB"));
    }
    let mut reader = Reader {
        parser: Parser::new_from_str(text),
        line: 1,
    };
    let mut event = reader.next()?;
    while matches!(event, Event::StreamStart | Event::DocumentStart(_)) {
        event = reader.next()?;
    }
    let value = reader.value(event, 0)?;
    if !matches!(reader.next()?, Event::DocumentEnd) || !matches!(reader.next()?, Event::StreamEnd)
    {
        return Err(reader.fail("expected a single document"));
    }
    Ok(value)
}

// ---- Draft check ------------------------------------------------------------------------------

/// Parse and check a recipe. A native recipe without a SHA-256 passes here, as a draft, and fails
/// [`Recipe::check_locked`].
pub fn parse_recipe(yaml: &str) -> Result<Recipe> {
    let value = read_yaml(yaml)?;
    if !RECIPE.is_valid(&value) {
        // Report the first location. It holds field names and indexes from the user's own file.
        let mut e = OsiError::invalid("Recipe violates the osi.yaml schema");
        if let Some(found) = RECIPE.iter_errors(&value).next() {
            let place = found.instance_path().to_string();
            if !place.is_empty() {
                e.message = format!("{} at {place}", e.message);
            }
        }
        return Err(e);
    }
    let mut recipe: Recipe = serde_json::from_value(value)?;
    recipe.source_sha256 = sha256_hex(yaml);
    recipe.check()?;
    Ok(recipe)
}

impl Recipe {
    /// SHA-256 of the exact `osi.yaml` bytes. Use it as `reproScriptSha256`.
    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    fn check(&self) -> Result<()> {
        validate_contract(&RECIPE, &serde_json::to_value(self)?)?;
        let mut ids = HashSet::new();
        for step in &self.steps {
            if matches!(step.id.as_str(), "inputs" | "samples") {
                return Err(at(&step.id, ErrorCode::InvalidArgument, "reserved step ID"));
            }
            if !ids.insert(&step.id) {
                return Err(at(
                    &step.id,
                    ErrorCode::InvalidArgument,
                    "duplicate step ID",
                ));
            }
        }
        let natives = self.steps.iter().filter_map(|s| s.native.as_ref());
        self.samples
            .iter()
            .chain(self.inputs.values().map(|i| &i.refs))
            .chain(natives.map(|n| &n.path))
            .try_for_each(|path| validate_relative_name(path))?;
        for step in &self.steps {
            let invalid = |message| at(&step.id, ErrorCode::InvalidArgument, message);
            for (port, reference) in &step.inputs {
                self.reference(reference).map_err(|mut e| {
                    e.message = format!("Step {}: {}", step.id, e.message);
                    e
                })?;
                if step.params.contains_key(port) {
                    return Err(invalid("a name is used in both `in` and `with`"));
                }
            }
            if step.foreach.is_some() && step.foreach_port().is_none() {
                return Err(invalid("`foreach` must name one of the step's inputs"));
            }
            if step.resources.shards.is_some_and(|n| n > 1) && step.foreach.is_none() {
                return Err(invalid(
                    "`shards` needs `foreach`, or every shard repeats all work",
                ));
            }
            if let Some(gb) = step.resources.mem_gb
                && (!gb.is_finite() || gb <= 0.0 || gb > 65_536.0)
            {
                return Err(invalid("`resources.mem_gb` must be finite and <= 65536"));
            }
        }
        for output in &self.outputs {
            if !matches!(self.reference(output)?, Reference::Step { .. }) {
                return Err(OsiError::invalid("Recipe outputs must be step outputs"));
            }
        }
        self.order().map(|_| ())
    }

    /// Resolve `inputs.<name>`, `samples` or `<step>.<port>`.
    pub fn reference(&self, text: &str) -> Result<Reference> {
        let found = match text.split_once('.') {
            None if text == "samples" && self.samples.is_some() => Some(Reference::Samples),
            Some(("inputs", name)) if self.inputs.contains_key(name) => {
                Some(Reference::Input { name: name.into() })
            }
            Some((id, port)) => self
                .steps
                .iter()
                .find(|s| s.id == id && s.out.contains_key(port))
                .map(|_| Reference::Step {
                    step: id.into(),
                    port: port.into(),
                }),
            None => None,
        };
        found.ok_or_else(|| {
            let mut known: Vec<String> =
                self.inputs.keys().map(|k| format!("inputs.{k}")).collect();
            known.extend(self.samples.iter().map(|_| "samples".to_owned()));
            for step in &self.steps {
                known.extend(step.out.keys().map(|port| format!("{}.{port}", step.id)));
            }
            let mut e = OsiError::invalid("Unknown reference");
            e.did_you_mean = did_you_mean(text, known.iter().map(String::as_str));
            e
        })
    }

    /// Steps in execution order. Independent steps keep the order they were written in.
    pub fn order(&self) -> Result<Vec<&Step>> {
        let index: HashMap<&str, usize> = self
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| (s.id.as_str(), i))
            .collect();
        let mut waiting = vec![0usize; self.steps.len()];
        let mut children = vec![Vec::new(); self.steps.len()];
        for (i, step) in self.steps.iter().enumerate() {
            for parent in self.parents(step)? {
                waiting[i] += 1;
                children[index[parent.as_str()]].push(i);
            }
        }
        let mut ready: BTreeSet<usize> = (0..waiting.len()).filter(|&i| waiting[i] == 0).collect();
        let mut order = Vec::with_capacity(self.steps.len());
        while let Some(i) = ready.pop_first() {
            order.push(&self.steps[i]);
            for &child in &children[i] {
                waiting[child] -= 1;
                if waiting[child] == 0 {
                    ready.insert(child);
                }
            }
        }
        if order.len() != self.steps.len() {
            let stuck = waiting.iter().position(|&n| n > 0).unwrap_or(0);
            return Err(at(
                &self.steps[stuck].id,
                ErrorCode::InvalidArgument,
                "steps form a cycle",
            ));
        }
        Ok(order)
    }

    fn parents(&self, step: &Step) -> Result<BTreeSet<String>> {
        let mut parents = BTreeSet::new();
        for text in step.inputs.values() {
            if let Reference::Step { step, .. } = self.reference(text)? {
                parents.insert(step);
            }
        }
        Ok(parents)
    }
}

impl Step {
    /// `foreach` names an input port, or the recipe input or step output bound to one.
    fn foreach_port(&self) -> Option<&str> {
        let name = self.foreach.as_deref()?;
        if let Some((port, _)) = self.inputs.get_key_value(name) {
            return Some(port);
        }
        self.inputs
            .iter()
            .find(|(_, r)| r.as_str() == name || r.strip_prefix("inputs.") == Some(name))
            .map(|(port, _)| port.as_str())
    }
}

// ---- Plan -------------------------------------------------------------------------------------

/// Installed packs by app ID. Host built-ins can be supplied the same way.
pub type Packs = BTreeMap<String, AppManifest>;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedStep {
    pub id: String,
    pub app: String,
    pub tool: String,
    /// Fixed arguments from `with`.
    pub args: Map<String, Value>,
    /// Arguments the runner fills in from recipe inputs or earlier steps.
    pub bindings: BTreeMap<String, Reference>,
    /// The binding to iterate over, one call per item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreach: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<Native>,
    #[serde(rename = "where")]
    pub place: Place,
    pub resources: Resources,
    pub after: BTreeSet<String>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub project: String,
    pub recipe_sha256: String,
    pub steps: Vec<PlannedStep>,
    pub outputs: Vec<String>,
    /// Things that were not checked. Show these to the user.
    pub warnings: Vec<String>,
}

impl Recipe {
    /// Resolve each step to one allowlisted tool, without touching any data.
    pub fn plan(&self, packs: &Packs) -> Result<Plan> {
        // Fields are public, so repeat the checks that make IDs safe to write into a script.
        self.check()?;
        if self.source_sha256.is_empty() {
            return Err(OsiError::invalid("Load recipes with parse_recipe"));
        }
        let mut warnings = Vec::new();
        for name in self.engines.keys().filter(|n| !packs.contains_key(*n)) {
            warnings.push(format!(
                "Engine pin {name} was not checked: no pack has that ID"
            ));
        }
        let mut steps = Vec::new();
        for step in self.order()? {
            steps.push(self.plan_step(step, packs, &mut warnings)?);
        }
        Ok(Plan {
            project: self.project.id.clone(),
            recipe_sha256: self.source_sha256.clone(),
            steps,
            outputs: self.outputs.clone(),
            warnings,
        })
    }

    fn plan_step(
        &self,
        step: &Step,
        packs: &Packs,
        warnings: &mut Vec<String>,
    ) -> Result<PlannedStep> {
        let fail = |code, message| at(&step.id, code, message);
        let unknown = || fail(ErrorCode::NotFound, "no installed pack provides this op");
        let (name, major) = step.op.split_once('/').ok_or_else(unknown)?;
        let app = name.split_once('.').ok_or_else(unknown)?.0;
        let pack = packs.get(app).ok_or_else(unknown)?;
        let Some(tool) = pack.capabilities.iter().find(|c| c.id == name) else {
            let mut e = unknown();
            e.did_you_mean = did_you_mean(name, pack.capabilities.iter().map(|c| c.id.as_str()));
            return Err(e);
        };
        if major != "1" {
            // osi-app.v2 has no operation version, so only the first one can be trusted.
            return Err(fail(
                ErrorCode::ReplayUnsupported,
                "only major version 1 is supported",
            ));
        }
        match self.engines.get(app) {
            Some(pin) if *pin != pack.version => {
                return Err(fail(
                    ErrorCode::ReplayUnsupported,
                    "installed engine version differs from the pin",
                ));
            }
            Some(_) => {}
            None => warnings.push(format!("Step {}: engine {app} is not pinned", step.id)),
        }
        if step.native.is_some() && tool.replays_native != Some(true) {
            return Err(fail(
                ErrorCode::ReplayUnsupported,
                "this tool cannot replay a native recipe",
            ));
        }
        if !matches!(tool.effect.as_str(), "read" | "compute") {
            return Err(fail(
                ErrorCode::ApprovalRequired,
                "this tool changes or sends data; run it separately with approval",
            ));
        }
        // Bound inputs arrive later, so check names and types here and required fields at run time.
        let mut partial = json!({"type": "object", "additionalProperties": false});
        for field in ["properties", "patternProperties", "$defs", "definitions"] {
            if let Some(value) = tool.input_schema.get(field) {
                partial[field] = value.clone();
            }
        }
        validate_args(&partial, &Value::Object(step.params.clone())).map_err(|mut e| {
            e.message = format!("Step {}: {}", step.id, e.message);
            e
        })?;
        let mut bindings = BTreeMap::new();
        for (port, text) in &step.inputs {
            let source = self.reference(text)?;
            if source != Reference::Samples
                && let Some(props) = tool.input_schema.get("properties").and_then(Value::as_object)
                && !props.contains_key(port)
            {
                if tool.input_schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                    let mut e = OsiError::new(
                        ErrorCode::UnknownArgument,
                        "Unknown recipe step input binding",
                    );
                    e.message = format!(
                        "Step {}: input `{port}` is not an argument of {name}",
                        step.id
                    );
                    e.did_you_mean = did_you_mean(port, props.keys().map(String::as_str));
                    return Err(e);
                }
                warnings.push(format!(
                    "Step {}: input {port} is not an argument of {name}",
                    step.id
                ));
            }
            bindings.insert(port.clone(), source);
        }
        Ok(PlannedStep {
            id: step.id.clone(),
            app: app.into(),
            tool: tool.tool.clone(),
            args: step.params.clone(),
            bindings,
            foreach: step.foreach_port().map(str::to_owned),
            native: step.native.clone(),
            place: step.place,
            resources: step.resources,
            after: self.parents(step)?,
        })
    }

    /// The `--locked` check: every step engine is pinned in `engines`, and every native recipe
    /// has a SHA-256 whose Vault file still matches it (opened with `O_NOFOLLOW | O_NONBLOCK`).
    pub fn check_locked(&self, project: &Vault) -> Result<()> {
        for step in &self.steps {
            if let Some((cap_name, _)) = step.op.split_once('/')
                && let Some((app, _)) = cap_name.split_once('.')
                && !self.engines.contains_key(app)
            {
                return Err(at(
                    &step.id,
                    ErrorCode::ReplayUnsupported,
                    "engine must be pinned in `engines` for locked recipes and exports",
                ));
            }
            let Some(native) = &step.native else { continue };
            let Some(expected) = &native.sha256 else {
                return Err(at(
                    &step.id,
                    ErrorCode::ReplayUnsupported,
                    "native recipe has no sha256, so it is only a draft",
                ));
            };
            let resolved = project.resolve_existing(&native.path)?;
            let bytes = read_regular_nofollow(&resolved, 64 * 1024 * 1024)?.ok_or_else(|| {
                OsiError::new(ErrorCode::NotFound, "Vault resource not found")
            })?;
            if sha256_hex(&bytes) != *expected {
                return Err(at(
                    &step.id,
                    ErrorCode::ReplayUnsupported,
                    "native recipe changed since it was locked",
                ));
            }
        }
        Ok(())
    }
}

// ---- Compiler ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Cli,
    Python,
    Slurm,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Compiled {
    /// Project-relative path to contents.
    pub files: BTreeMap<String, String>,
    /// Desktop-only steps left out of a SLURM export.
    pub omitted: Vec<String>,
    pub warnings: Vec<String>,
}

impl Recipe {
    /// Export scripts for a locked recipe. `project` is the folder that holds `osi.yaml`.
    pub fn compile(&self, target: Target, packs: &Packs, project: &Vault) -> Result<Compiled> {
        let plan = self.plan(packs)?;
        self.check_locked(project)?;
        plan.compile(target)
    }
}

/// Every interpolated value is a schema-checked ID, a hash or a number. The project title and
/// tool arguments are never written into a script.
fn run_args(step: &PlannedStep) -> Vec<String> {
    let mut args = vec![
        "recipe".to_owned(),
        "run".into(),
        RECIPE_FILE.into(),
        "--offline".into(),
        "--locked".into(),
        format!("--step={}", step.id),
    ];
    if step.foreach.is_some() {
        // Always explicit: an engine must not guess its shard from scheduler variables.
        args.push("--shard=0/1".into());
    }
    args
}

impl Plan {
    fn compile(&self, target: Target) -> Result<Compiled> {
        let mut compiled = Compiled {
            files: BTreeMap::new(),
            omitted: Vec::new(),
            warnings: self.warnings.clone(),
        };
        match target {
            Target::Cli => {
                let mut script = self.bash_header("compiled/run.sh");
                script.push_str("cd -P \"$(dirname \"$0\")/..\"\n");
                script.push_str(&self.bash_guard());
                for step in &self.steps {
                    writeln!(script, "\"$OSI\" {}", run_args(step).join(" ")).unwrap();
                }
                compiled.files.insert("compiled/run.sh".into(), script);
            }
            Target::Python => {
                compiled
                    .files
                    .insert("compiled/run.py".into(), self.python()?);
            }
            Target::Slurm => self.slurm(&mut compiled)?,
        }
        Ok(compiled)
    }

    fn bash_header(&self, usage: &str) -> String {
        format!(
            "#!/usr/bin/env bash\n# Generated by openscienceinfra recipe export. Do not edit.\n\
             # Project: {}\n# Usage: bash {usage}\nset -euo pipefail\n",
            self.project
        )
    }

    /// Use the project folder as the vault, and stop when `osi.yaml` was edited after the export.
    /// The scripts name steps, not their content.
    fn bash_guard(&self) -> String {
        format!(
            r#"OSI="${{OSI_BIN:-openscienceinfra}}"
export OSI_VAULT_ROOT="$PWD"
if command -v sha256sum >/dev/null; then sum=$(sha256sum {RECIPE_FILE}); else sum=$(shasum -a 256 {RECIPE_FILE}); fi
if [ "${{sum%% *}}" != "{}" ]; then
  echo "{RECIPE_FILE} changed after this script was exported. Export it again." >&2
  exit 1
fi
"#,
            self.recipe_sha256
        )
    }

    fn python(&self) -> Result<String> {
        let mut steps = String::new();
        for step in &self.steps {
            // A JSON array of plain ASCII strings is also a Python list.
            writeln!(steps, "    {},", serde_json::to_string(&run_args(step))?).unwrap();
        }
        Ok(format!(
            r#"#!/usr/bin/env python3
"""Generated by openscienceinfra recipe export. Do not edit.

Project: {project}
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECIPE_SHA256 = "{sha}"
STEPS = [
{steps}]


def main():
    recipe = (ROOT / "{RECIPE_FILE}").read_bytes()
    if hashlib.sha256(recipe).hexdigest() != RECIPE_SHA256:
        sys.exit("{RECIPE_FILE} changed after this script was exported. Export it again.")
    osi = os.environ.get("OSI_BIN") or "openscienceinfra"
    env = dict(os.environ, OSI_VAULT_ROOT=str(ROOT))
    for args in STEPS:
        code = subprocess.run([osi, *args], cwd=ROOT, env=env).returncode
        if code:
            sys.exit(code)


if __name__ == "__main__":
    main()
"#,
            project = self.project,
            sha = self.recipe_sha256,
        ))
    }

    fn slurm(&self, compiled: &mut Compiled) -> Result<()> {
        let mut submit = self.bash_header("compiled/submit.sh");
        submit.push_str("cd -P \"$(dirname \"$0\")/..\"\n");
        submit.push_str(&self.bash_guard());
        writeln!(submit, "\"$OSI\" recipe check {RECIPE_FILE} --locked").unwrap();
        submit.push_str("mkdir -p .osi/logs\n");
        let mut jobs: HashMap<&str, usize> = HashMap::new();
        for step in &self.steps {
            if step.place == Place::Desktop {
                compiled.omitted.push(step.id.clone());
                continue;
            }
            let job = jobs.len() + 1;
            // The number keeps `A` and `a` apart on case-insensitive disks.
            let file = format!("compiled/{job:02}-{}.sbatch", step.id);
            let mut parents = Vec::new();
            for parent in &step.after {
                let Some(id) = jobs.get(parent.as_str()) else {
                    return Err(at(
                        &step.id,
                        ErrorCode::InvalidArgument,
                        "depends on a desktop-only step, so it cannot run on SLURM",
                    ));
                };
                parents.push(format!(":${{job_{id}%%;*}}"));
            }
            write!(
                submit,
                "job_{job}=$(sbatch --parsable --job-name=osi-{}",
                step.id
            )
            .unwrap();
            if !parents.is_empty() {
                write!(
                    submit,
                    " --dependency=\"afterok{}\" --kill-on-invalid-dep=yes",
                    parents.concat()
                )
                .unwrap();
            }
            let shards = step.resources.shards.unwrap_or(1);
            let log = if shards > 1 {
                write!(submit, " --array=0-{}", shards - 1).unwrap();
                "%x-%A_%a"
            } else {
                "%x-%j"
            };
            if let Some(cpus) = step.resources.cpus {
                write!(submit, " --cpus-per-task={cpus}").unwrap();
            }
            if let Some(gb) = step.resources.mem_gb {
                if !gb.is_finite() || gb <= 0.0 || gb > 65_536.0 {
                    return Err(at(
                        &step.id,
                        ErrorCode::InvalidArgument,
                        "`resources.mem_gb` must be finite and <= 65536",
                    ));
                }
                let mem_mb = (gb * 1024.0).ceil();
                write!(submit, " --mem={}M", mem_mb as u64).unwrap();
            }
            if let Some(minutes) = step.resources.time_min {
                write!(submit, " --time={minutes}").unwrap();
            }
            writeln!(submit, " --output=.osi/logs/{log}.log {file})").unwrap();
            writeln!(submit, "echo \"{}: job ${{job_{job}%%;*}}\"", step.id).unwrap();

            let mut args = run_args(step);
            if shards > 1 {
                args.pop();
                args.push(format!("--shard=\"$SLURM_ARRAY_TASK_ID/{shards}\""));
            }
            // sbatch runs a copy of this file, so $0 does not point at the project.
            let script = format!(
                "{}cd -P \"${{SLURM_SUBMIT_DIR:?Submit with compiled/submit.sh}}\"\n{}exec \"$OSI\" {}\n",
                self.bash_header("compiled/submit.sh"),
                self.bash_guard(),
                args.join(" ")
            );
            compiled.files.insert(file, script);
            jobs.insert(&step.id, job);
        }
        if jobs.is_empty() {
            return Err(OsiError::invalid("Every step is desktop-only"));
        }
        compiled.files.insert("compiled/submit.sh".into(), submit);
        Ok(())
    }
}

// ---- Offline Preflight DAG Validator & Inspector (`recipe inspect`) ---------------------------

pub const RECIPE_INSPECT_SCHEMA: &str = "osi.recipe-inspect/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectSeverity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipeInspectFinding {
    pub severity: InspectSeverity,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did_you_mean: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnginePinInspection {
    pub engine: String,
    pub raw_pin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    pub valid_format: bool,
    pub matches_installed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepInspection {
    pub id: String,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub depends_on: Vec<String>,
    pub resolved_bindings: BTreeMap<String, String>,
    pub unresolved_bindings: Vec<String>,
    pub requires_calibration: bool,
    pub calibration_supplied: bool,
    pub requires_design: bool,
    pub design_supplied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_native: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct RecipeInspectOptions<'a> {
    pub project_vault: Option<&'a Vault>,
    pub external_design: Option<&'a Value>,
    pub pack_manifest_digests: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipeInspection {
    pub schema_version: String,
    pub ok: bool,
    pub format: String,
    pub recipe_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_title: Option<String>,
    pub acyclic: bool,
    pub execution_order: Vec<String>,
    pub cycle_steps: Vec<String>,
    pub duplicate_step_ids: Vec<String>,
    pub unresolved_bindings: Vec<String>,
    pub steps_missing_calibration: Vec<String>,
    pub steps_missing_design: Vec<String>,
    pub engine_pins: Vec<EnginePinInspection>,
    pub steps: Vec<StepInspection>,
    pub error_count: usize,
    pub warning_count: usize,
    pub findings: Vec<RecipeInspectFinding>,
}

static STRICT_SEMVER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
        .unwrap()
});
static SAFE_ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,64}$").unwrap());
static SAFE_APP_SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").unwrap());
static HEX64_LOWER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());

fn check_json_depth(val: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match val {
        Value::Array(arr) => arr.iter().all(|v| check_json_depth(v, depth + 1)),
        Value::Object(map) => map.values().all(|v| check_json_depth(v, depth + 1)),
        _ => true,
    }
}

fn plain_ident(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_scale_param_name(name: &str) -> bool {
    matches!(
        plain_ident(name).as_str(),
        "umperpx" | "pxperum" | "umperpixel" | "pixelsperum" | "pixelsizeum"
    )
}

fn collect_schema_properties<'a>(schema: &'a Value, out: &mut BTreeMap<&'a str, &'a Value>) {
    for kw in ["allOf", "anyOf", "oneOf"] {
        if let Some(arr) = schema.get(kw).and_then(Value::as_array) {
            for branch in arr {
                collect_schema_properties(branch, out);
            }
        }
    }
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            out.insert(k.as_str(), v);
        }
    }
}

fn schema_reports_p_values(schema: &Value) -> bool {
    let mut props = BTreeMap::new();
    collect_schema_properties(schema, &mut props);
    props.into_iter().any(|(name, prop)| {
        let p = plain_ident(name);
        p.ends_with("pvalue")
            || p.ends_with("qvalue")
            || matches!(p.as_str(), "p" | "q" | "pval" | "qval" | "padj" | "fdr")
            || schema_reports_p_values(prop)
            || prop.get("items").is_some_and(schema_reports_p_values)
    })
}

fn capability_requires_design(
    app: &str,
    cap: &crate::manifest::Capability,
    params: Option<&Map<String, Value>>,
) -> bool {
    let tool = cap.tool.as_str();
    let known_inferential = matches!(
        (app, tool),
        (
            "sigcurve",
            "run_hypothesis_test"
                | "run_anova_reml"
                | "run_survival"
                | "compare_models"
                | "auto_analyze_study"
        ) | (
            "flowcyto",
            "cohort_stats" | "cohort_highdim" | "compare_samples"
        )
    ) || matches!(
        tool,
        "cohort_stats"
            | "run_hypothesis_test"
            | "run_anova_reml"
            | "run_survival"
            | "compare_groups"
            | "ttest"
            | "anova"
            | "one_way_anova"
            | "two_way_anova"
            | "mann_whitney"
            | "kruskal_wallis"
    );
    if known_inferential {
        return true;
    }
    if matches!(tool, "gel_quant" | "qpcr_ddct")
        && params.is_some_and(|m| m.get("compare").is_some_and(|v| !v.is_null()))
    {
        return true;
    }
    if cap
        .input_schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|reqs| {
            reqs.iter()
                .filter_map(Value::as_str)
                .any(|r| matches!(r, "design" | "designPath" | "studyDesign"))
        })
    {
        return true;
    }
    cap.output_schema
        .as_ref()
        .is_some_and(schema_reports_p_values)
}

/// Extract `${...}` template variable expressions from an arbitrary JSON `Value`, returning
/// `(expressions, has_unclosed_template)` along with the JSON field path where each occurred.
fn extract_template_expressions(
    val: &Value,
    field_path: &str,
    out: &mut Vec<(String, String)>,
    unclosed: &mut Vec<String>,
) {
    match val {
        Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${") {
                let after = &rest[start + 2..];
                if let Some(end) = after.find('}') {
                    out.push((field_path.to_owned(), after[..end].trim().to_owned()));
                    rest = &after[end + 1..];
                } else {
                    unclosed.push(field_path.to_owned());
                    break;
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                extract_template_expressions(item, &format!("{field_path}[{idx}]"), out, unclosed);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let sub = if field_path.is_empty() {
                    k.clone()
                } else {
                    format!("{field_path}.{k}")
                };
                extract_template_expressions(v, &sub, out, unclosed);
            }
        }
        _ => {}
    }
}

fn contains_template_syntax(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${"),
        Value::Array(arr) => arr.iter().any(contains_template_syntax),
        Value::Object(map) => map.values().any(contains_template_syntax),
        _ => false,
    }
}

/// Parse an engine pin entry `(raw_key, raw_val)` supporting:
/// - `("sigcurve", "0.3.2")`
/// - `("sigcurve", "0.3.2@sha256:<64hex>")` or `("sigcurve", "0.3.2#sha256:<64hex>")`
/// - `("sigcurve", "sigcurve@0.3.2")` or `("sigcurve", "sigcurve@0.3.2@sha256:<64hex>")`
/// - `("sigcurve@0.3.2", "sha256:<64hex>")`
fn parse_engine_pin_spec(
    raw_key: &str,
    raw_val: &str,
) -> std::result::Result<(String, String, Option<String>), String> {
    if let Some((app_from_key, ver_from_key)) = raw_key.split_once('@') {
        if !SAFE_APP_SLUG_RE.is_match(app_from_key) {
            return Err(format!("invalid engine slug `{app_from_key}`"));
        }
        if !STRICT_SEMVER_RE.is_match(ver_from_key) {
            return Err(format!(
                "invalid SemVer `{ver_from_key}` in engine key `{raw_key}`"
            ));
        }
        let digest = raw_val
            .strip_prefix("sha256:")
            .filter(|h| HEX64_LOWER_RE.is_match(h))
            .ok_or_else(|| {
                format!("expected `sha256:<64-lowercase-hex>` digest for `{raw_key}`, got `{raw_val}`")
            })?;
        return Ok((
            app_from_key.to_owned(),
            ver_from_key.to_owned(),
            Some(digest.to_owned()),
        ));
    }

    if !SAFE_APP_SLUG_RE.is_match(raw_key) {
        return Err(format!("invalid engine slug `{raw_key}`"));
    }

    let trimmed = raw_val.trim();
    // Strip optional `<app>@` prefix if present (must match `raw_key`)
    let rest = if let Some((prefix_app, after_at)) = trimmed.split_once('@') {
        if !after_at.starts_with("sha256:") && !after_at.contains(':') {
            if prefix_app != raw_key {
                return Err(format!(
                    "engine pin `{trimmed}` names `{prefix_app}` instead of `{raw_key}`"
                ));
            }
            after_at
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let (ver_part, digest_opt) = if let Some((v, d)) = rest.split_once('@') {
        let hex = d.strip_prefix("sha256:").ok_or_else(|| {
            format!("digest pin on `{raw_key}` must use `sha256:<64-lowercase-hex>`, got `{d}`")
        })?;
        if !HEX64_LOWER_RE.is_match(hex) {
            return Err(format!(
                "digest pin on `{raw_key}` must be 64 lowercase hex chars, got `{hex}`"
            ));
        }
        (v, Some(hex.to_owned()))
    } else if let Some((v, d)) = rest.split_once('#') {
        let hex = d.strip_prefix("sha256:").ok_or_else(|| {
            format!("digest pin on `{raw_key}` must use `sha256:<64-lowercase-hex>`, got `{d}`")
        })?;
        if !HEX64_LOWER_RE.is_match(hex) {
            return Err(format!(
                "digest pin on `{raw_key}` must be 64 lowercase hex chars, got `{hex}`"
            ));
        }
        (v, Some(hex.to_owned()))
    } else {
        (rest, None)
    };

    if !STRICT_SEMVER_RE.is_match(ver_part) {
        return Err(format!(
            "engine `{raw_key}` version `{ver_part}` is not a valid SemVer (expected MAJOR.MINOR.PATCH)"
        ));
    }

    Ok((raw_key.to_owned(), ver_part.to_owned(), digest_opt))
}

/// Offline preflight DAG validator and inspector for `osi.yaml` / `osi.recipe.json` recipes.
pub fn inspect_recipe(raw: &str, packs: &Packs) -> RecipeInspection {
    inspect_recipe_with_options(raw, packs, &RecipeInspectOptions::default())
}

/// Offline preflight DAG validator and inspector with optional Vault & study-design context.
pub fn inspect_recipe_with_options(
    raw: &str,
    packs: &Packs,
    opts: &RecipeInspectOptions<'_>,
) -> RecipeInspection {
    let trimmed_raw = raw.trim_start();
    let format = if trimmed_raw.starts_with('{') {
        "json".to_owned()
    } else {
        "yaml".to_owned()
    };
    let recipe_sha256 = sha256_hex(raw);
    let mut findings: Vec<RecipeInspectFinding> = Vec::new();
    let push_finding = |list: &mut Vec<RecipeInspectFinding>,
                        severity: InspectSeverity,
                        code: &str,
                        message: String,
                        step_id: Option<String>,
                        field: Option<String>,
                        did_you_mean: Option<String>,
                        remediation: Option<String>| {
        list.push(RecipeInspectFinding {
            severity,
            code: code.to_owned(),
            message,
            step_id,
            field,
            did_you_mean,
            remediation,
        });
    };

    let finish = |findings: Vec<RecipeInspectFinding>,
                  project_id: Option<String>,
                  project_title: Option<String>,
                  acyclic: bool,
                  execution_order: Vec<String>,
                  cycle_steps: Vec<String>,
                  duplicate_step_ids: Vec<String>,
                  unresolved_bindings: Vec<String>,
                  steps_missing_calibration: Vec<String>,
                  steps_missing_design: Vec<String>,
                  engine_pins: Vec<EnginePinInspection>,
                  steps: Vec<StepInspection>|
     -> RecipeInspection {
        let error_count = findings
            .iter()
            .filter(|f| f.severity == InspectSeverity::Error)
            .count();
        let warning_count = findings
            .iter()
            .filter(|f| f.severity == InspectSeverity::Warning)
            .count();
        RecipeInspection {
            schema_version: RECIPE_INSPECT_SCHEMA.to_owned(),
            ok: error_count == 0 && acyclic,
            format,
            recipe_sha256,
            project_id,
            project_title,
            acyclic,
            execution_order,
            cycle_steps,
            duplicate_step_ids,
            unresolved_bindings,
            steps_missing_calibration,
            steps_missing_design,
            engine_pins,
            steps,
            error_count,
            warning_count,
            findings,
        }
    };

    if raw.len() > MAX_BYTES {
        push_finding(
            &mut findings,
            InspectSeverity::Error,
            "RECIPE_TOO_LARGE",
            "Recipe exceeds 1 MiB maximum size".to_owned(),
            None,
            None,
            None,
            Some("Split large literal payloads into Vault input files referenced via `inputs`.".to_owned()),
        );
        return finish(
            findings,
            None,
            None,
            false,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
    }

    let doc: Value = if trimmed_raw.starts_with('{') {
        match serde_json::from_str::<Value>(raw) {
            Ok(v) if check_json_depth(&v, 0) => v,
            Ok(_) => {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_RECIPE_SYNTAX",
                    "JSON recipe exceeds maximum nesting depth (64)".to_owned(),
                    None,
                    None,
                    None,
                    None,
                );
                return finish(
                    findings,
                    None,
                    None,
                    false,
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                );
            }
            Err(e) => {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_RECIPE_SYNTAX",
                    format!("Malformed JSON recipe: {e}"),
                    None,
                    None,
                    None,
                    None,
                );
                return finish(
                    findings,
                    None,
                    None,
                    false,
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                );
            }
        }
    } else {
        match read_yaml(raw) {
            Ok(v) => v,
            Err(e) => {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_RECIPE_SYNTAX",
                    e.message,
                    None,
                    None,
                    None,
                    None,
                );
                return finish(
                    findings,
                    None,
                    None,
                    false,
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                );
            }
        }
    };

    let Some(root_obj) = doc.as_object() else {
        push_finding(
            &mut findings,
            InspectSeverity::Error,
            "INVALID_RECIPE_ROOT",
            "Recipe root document must be a YAML/JSON mapping".to_owned(),
            None,
            None,
            None,
            None,
        );
        return finish(
            findings,
            None,
            None,
            false,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
    };

    const ALLOWED_ROOT_KEYS: &[&str] = &[
        "osi", "project", "samples", "engines", "inputs", "steps", "outputs",
    ];
    for key in root_obj.keys() {
        if !ALLOWED_ROOT_KEYS.contains(&key.as_str()) {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "UNKNOWN_RECIPE_FIELD",
                format!("Unknown top-level recipe field `{key}`"),
                None,
                Some(key.clone()),
                did_you_mean(key, ALLOWED_ROOT_KEYS.iter().copied())
                    .into_iter()
                    .next(),
                None,
            );
        }
    }
    for req in ["osi", "project", "engines", "inputs", "steps", "outputs"] {
        if !root_obj.contains_key(req) {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "MISSING_REQUIRED_FIELD",
                format!("Missing required top-level field `{req}`"),
                None,
                Some(req.to_owned()),
                None,
                None,
            );
        }
    }

    if root_obj.get("osi").and_then(Value::as_u64) != Some(1) {
        push_finding(
            &mut findings,
            InspectSeverity::Error,
            "UNSUPPORTED_RECIPE_VERSION",
            "Top-level `osi` version must equal 1".to_owned(),
            None,
            Some("osi".to_owned()),
            None,
            Some("Set `osi: 1` at the top of the recipe.".to_owned()),
        );
    }

    let project_id = root_obj
        .get("project")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let project_title = root_obj
        .get("project")
        .and_then(|p| p.get("title"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Some(proj_obj) = root_obj.get("project").and_then(Value::as_object) {
        for k in proj_obj.keys() {
            if !matches!(k.as_str(), "id" | "title") {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "UNKNOWN_RECIPE_FIELD",
                    format!("Unknown `project.{k}` field"),
                    None,
                    Some(format!("project.{k}")),
                    did_you_mean(k, ["id", "title"]).into_iter().next(),
                    None,
                );
            }
        }
    }
    match project_id.as_deref() {
        Some(id) if SAFE_ID_RE.is_match(id) => {}
        _ => push_finding(
            &mut findings,
            InspectSeverity::Error,
            "INVALID_PROJECT_ID",
            "`project.id` must match `^[a-zA-Z0-9_-]{1,64}$`".to_owned(),
            None,
            Some("project.id".to_owned()),
            None,
            None,
        ),
    }
    if project_title.as_deref().is_none_or(str::is_empty) {
        push_finding(
            &mut findings,
            InspectSeverity::Error,
            "INVALID_PROJECT_TITLE",
            "`project.title` must be a non-empty string".to_owned(),
            None,
            Some("project.title".to_owned()),
            None,
            None,
        );
    }

    // Validate `samples` and check if it points to a `design.v1` JSON
    let mut samples_rel: Option<String> = None;
    let mut has_global_design = opts.external_design.is_some();
    if let Some(ext_design) = opts.external_design {
        match crate::design::validate_design(ext_design, true) {
            Ok(d) => {
                if d.biological_n(None).unwrap_or(0) < 2 {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "INSUFFICIENT_BIOLOGICAL_REPLICATES",
                        "Supplied design.v1 has fewer than 2 independent biological units (n_bio < 2)".to_owned(),
                        None,
                        Some("design".to_owned()),
                        None,
                        Some("Provide at least 2 independent biological units before running inferential p-value tools.".to_owned()),
                    );
                }
            }
            Err(e) => push_finding(
                &mut findings,
                InspectSeverity::Error,
                "INVALID_STUDY_DESIGN",
                format!("Supplied study design failed inferential validation: {}", e.message),
                None,
                Some("design".to_owned()),
                None,
                Some("Confirm `source: \"user_confirmed\"` and verify unit nesting in `design.v1`.".to_owned()),
            ),
        }
    }

    if let Some(s_val) = root_obj.get("samples") {
        if let Some(s) = s_val.as_str() {
            if validate_relative_name(s).is_err() {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_RELATIVE_PATH",
                    format!("`samples` path `{s}` is not a safe Vault-relative path"),
                    None,
                    Some("samples".to_owned()),
                    None,
                    None,
                );
            } else {
                samples_rel = Some(s.to_owned());
                if s.to_ascii_lowercase().ends_with(".json") {
                    has_global_design = true;
                    if let Some(pv) = opts.project_vault
                        && let Ok(resolved) = pv.resolve_existing(s)
                        && let Ok(bytes) = std::fs::read(resolved)
                        && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                        && val.get("schemaVersion").and_then(Value::as_str) == Some("design.v1")
                    {
                        match crate::design::validate_design(&val, true) {
                            Ok(d) if d.biological_n(None).unwrap_or(0) < 2 => push_finding(
                                &mut findings,
                                InspectSeverity::Error,
                                "INSUFFICIENT_BIOLOGICAL_REPLICATES",
                                format!("`samples` design `{s}` has fewer than 2 biological units (n_bio < 2)"),
                                None,
                                Some("samples".to_owned()),
                                None,
                                None,
                            ),
                            Ok(_) => {}
                            Err(e) => push_finding(
                                &mut findings,
                                InspectSeverity::Error,
                                "INVALID_STUDY_DESIGN",
                                format!("`samples` design `{s}` failed inferential validation: {}", e.message),
                                None,
                                Some("samples".to_owned()),
                                None,
                                None,
                            ),
                        }
                    }
                }
            }
        } else {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "INVALID_SAMPLES_FIELD",
                "`samples` must be a relative path string".to_owned(),
                None,
                Some("samples".to_owned()),
                None,
                None,
            );
        }
    }

    // Validate `inputs`
    let mut declared_inputs: BTreeSet<String> = BTreeSet::new();
    let mut design_input_names: BTreeSet<String> = BTreeSet::new();
    if let Some(inputs_obj) = root_obj.get("inputs").and_then(Value::as_object) {
        for (inp_name, inp_val) in inputs_obj {
            if !SAFE_ID_RE.is_match(inp_name) {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_INPUT_NAME",
                    format!("Input name `{inp_name}` must match `^[a-zA-Z0-9_-]{{1,64}}$`"),
                    None,
                    Some(format!("inputs.{inp_name}")),
                    None,
                    None,
                );
                continue;
            }
            declared_inputs.insert(inp_name.clone());
            let Some(inp_map) = inp_val.as_object() else {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_INPUT_SPEC",
                    format!("`inputs.{inp_name}` must be an object with `type` and `refs`"),
                    None,
                    Some(format!("inputs.{inp_name}")),
                    None,
                    None,
                );
                continue;
            };
            let kind = inp_map.get("type").and_then(Value::as_str).unwrap_or("");
            let refs = inp_map.get("refs").and_then(Value::as_str).unwrap_or("");
            if kind.is_empty() || refs.is_empty() {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_INPUT_SPEC",
                    format!("`inputs.{inp_name}` requires non-empty `type` and `refs` strings"),
                    None,
                    Some(format!("inputs.{inp_name}")),
                    None,
                    None,
                );
            } else if validate_relative_name(refs).is_err() {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_RELATIVE_PATH",
                    format!("`inputs.{inp_name}.refs` (`{refs}`) is not a safe Vault-relative path"),
                    None,
                    Some(format!("inputs.{inp_name}.refs")),
                    None,
                    None,
                );
            }
            let lower_kind = kind.to_ascii_lowercase();
            let lower_refs = refs.to_ascii_lowercase();
            if lower_kind.contains("design")
                || lower_refs.ends_with("design.json")
                || lower_refs.ends_with("design.v1.json")
            {
                design_input_names.insert(inp_name.clone());
            }
        }
    }

    // Validate `engines` (`app@version` & digest pin formatting)
    let mut engine_pins: Vec<EnginePinInspection> = Vec::new();
    let mut pinned_versions: BTreeMap<String, String> = BTreeMap::new();
    if let Some(eng_obj) = root_obj.get("engines").and_then(Value::as_object) {
        for (raw_key, raw_val_v) in eng_obj {
            let Some(raw_val) = raw_val_v.as_str() else {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_ENGINE_PIN",
                    format!("Engine pin `{raw_key}` must be a version/digest string"),
                    None,
                    Some(format!("engines.{raw_key}")),
                    None,
                    Some("Pin engines as `app: \"1.2.3\"` or `app: \"1.2.3@sha256:<64-lowercase-hex>\"`.".to_owned()),
                );
                engine_pins.push(EnginePinInspection {
                    engine: raw_key.clone(),
                    raw_pin: raw_val_v.to_string(),
                    version: None,
                    digest_sha256: None,
                    installed_version: packs.get(raw_key).map(|p| p.version.clone()),
                    valid_format: false,
                    matches_installed: false,
                });
                continue;
            };

            match parse_engine_pin_spec(raw_key, raw_val) {
                Ok((app_slug, ver, digest_opt)) => {
                    let installed = packs.get(&app_slug);
                    let installed_ver = installed.map(|p| p.version.clone());
                    let mut matches_installed = false;
                    if let Some(pack) = installed {
                        if pack.version == ver {
                            matches_installed = true;
                            if let (Some(expected_digest), Some(actual_digest)) = (
                                digest_opt.as_deref(),
                                opts.pack_manifest_digests.get(&app_slug).map(String::as_str),
                            ) && expected_digest != actual_digest
                            {
                                matches_installed = false;
                                push_finding(
                                    &mut findings,
                                    InspectSeverity::Error,
                                    "ENGINE_DIGEST_MISMATCH",
                                    format!(
                                        "Engine `{app_slug}` digest pin `sha256:{expected_digest}` differs from installed pack manifest `sha256:{actual_digest}`"
                                    ),
                                    None,
                                    Some(format!("engines.{raw_key}")),
                                    None,
                                    Some(format!("Update `engines.{app_slug}` digest to `sha256:{actual_digest}`.")),
                                );
                            }
                        } else {
                            push_finding(
                                &mut findings,
                                InspectSeverity::Error,
                                "ENGINE_VERSION_MISMATCH",
                                format!(
                                    "Engine `{app_slug}` pinned to `{ver}`, but installed pack is `{}`",
                                    pack.version
                                ),
                                None,
                                Some(format!("engines.{raw_key}")),
                                None,
                                Some(format!("Install `{app_slug}@{ver}` or update pin to `{}`.", pack.version)),
                            );
                        }
                    } else {
                        push_finding(
                            &mut findings,
                            InspectSeverity::Warning,
                            "UNKNOWN_ENGINE_PIN",
                            format!("Engine pin `{app_slug}` could not be checked against installed packs"),
                            None,
                            Some(format!("engines.{raw_key}")),
                            did_you_mean(&app_slug, packs.keys().map(String::as_str))
                                .into_iter()
                                .next(),
                            None,
                        );
                    }
                    if pinned_versions.insert(app_slug.clone(), ver.clone()).is_some() {
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "DUPLICATE_ENGINE_PIN",
                            format!("Engine `{app_slug}` is pinned multiple times in `engines`"),
                            None,
                            Some(format!("engines.{raw_key}")),
                            None,
                            None,
                        );
                    }
                    engine_pins.push(EnginePinInspection {
                        engine: app_slug,
                        raw_pin: raw_val.to_owned(),
                        version: Some(ver),
                        digest_sha256: digest_opt,
                        installed_version: installed_ver,
                        valid_format: true,
                        matches_installed,
                    });
                }
                Err(reason) => {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "INVALID_ENGINE_PIN",
                        format!("Invalid engine/digest pin `{raw_key}: {raw_val}` — {reason}"),
                        None,
                        Some(format!("engines.{raw_key}")),
                        None,
                        Some("Use strict SemVer `MAJOR.MINOR.PATCH` with optional `@sha256:<64-lowercase-hex>`.".to_owned()),
                    );
                    engine_pins.push(EnginePinInspection {
                        engine: raw_key.clone(),
                        raw_pin: raw_val.to_owned(),
                        version: None,
                        digest_sha256: None,
                        installed_version: packs.get(raw_key).map(|p| p.version.clone()),
                        valid_format: false,
                        matches_installed: false,
                    });
                }
            }
        }
    }

    // First pass over `steps`: collect step IDs, duplicates, and declared `out` ports
    let steps_arr = match root_obj.get("steps").and_then(Value::as_array) {
        Some(arr) if !arr.is_empty() => arr,
        _ => {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "EMPTY_STEPS",
                "`steps` must be a non-empty array of step objects".to_owned(),
                None,
                Some("steps".to_owned()),
                None,
                None,
            );
            return finish(
                findings,
                project_id,
                project_title,
                false,
                vec![],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![],
                engine_pins,
                vec![],
            );
        }
    };

    let mut seen_step_ids: HashSet<String> = HashSet::new();
    let mut duplicate_step_ids: Vec<String> = Vec::new();
    let mut step_out_ports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unique_step_records: Vec<(String, &Map<String, Value>)> = Vec::new();

    for (idx, step_val) in steps_arr.iter().enumerate() {
        let Some(step_obj) = step_val.as_object() else {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "INVALID_STEP_OBJECT",
                format!("`steps[{idx}]` must be a mapping/object"),
                None,
                Some(format!("steps[{idx}]")),
                None,
                None,
            );
            continue;
        };
        let raw_id = step_obj.get("id").and_then(Value::as_str).unwrap_or("");
        if !SAFE_ID_RE.is_match(raw_id) {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "INVALID_STEP_ID",
                format!("`steps[{idx}].id` (`{raw_id}`) must match `^[a-zA-Z0-9_-]{{1,64}}$`"),
                None,
                Some(format!("steps[{idx}].id")),
                None,
                None,
            );
            continue;
        }
        if matches!(raw_id, "inputs" | "samples") {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "RESERVED_STEP_ID",
                format!("Step ID `{raw_id}` is reserved (`inputs` and `samples` cannot be step IDs)"),
                Some(raw_id.to_owned()),
                Some("id".to_owned()),
                None,
                None,
            );
            continue;
        }
        if !seen_step_ids.insert(raw_id.to_owned()) {
            if !duplicate_step_ids.contains(&raw_id.to_owned()) {
                duplicate_step_ids.push(raw_id.to_owned());
            }
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "DUPLICATE_STEP_ID",
                format!("Duplicate step ID `{raw_id}`"),
                Some(raw_id.to_owned()),
                Some("id".to_owned()),
                None,
                Some("Assign every step in `steps` a unique `id`.".to_owned()),
            );
            continue;
        }
        let mut ports = BTreeSet::new();
        if let Some(out_obj) = step_obj.get("out").and_then(Value::as_object) {
            for port_name in out_obj.keys() {
                if SAFE_ID_RE.is_match(port_name) {
                    ports.insert(port_name.clone());
                } else {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "INVALID_OUTPUT_PORT",
                        format!("Step `{raw_id}` output port `{port_name}` is invalid"),
                        Some(raw_id.to_owned()),
                        Some(format!("out.{port_name}")),
                        None,
                        None,
                    );
                }
            }
        } else {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "MISSING_STEP_OUT",
                format!("Step `{raw_id}` is missing required `out` port mapping"),
                Some(raw_id.to_owned()),
                Some("out".to_owned()),
                None,
                None,
            );
        }
        step_out_ports.insert(raw_id.to_owned(), ports);
        unique_step_records.push((raw_id.to_owned(), step_obj));
    }

    // Build universe of valid reference targets for resolution & fuzzy suggestions
    let mut valid_ref_targets: Vec<String> = declared_inputs
        .iter()
        .map(|k| format!("inputs.{k}"))
        .collect();
    if samples_rel.is_some() {
        valid_ref_targets.push("samples".to_owned());
    }
    for (sid, ports) in &step_out_ports {
        for p in ports {
            valid_ref_targets.push(format!("{sid}.{p}"));
        }
    }

    let resolve_ref_expr = |expr: &str| -> Option<(String, Option<String>)> {
        let clean = expr
            .trim()
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .map(str::trim)
            .unwrap_or_else(|| expr.trim());
        if clean == "samples" && samples_rel.is_some() {
            return Some(("samples".to_owned(), None));
        }
        let (lhs, rhs) = clean.split_once('.')?;
        if lhs == "inputs" && declared_inputs.contains(rhs) {
            return Some((format!("inputs.{rhs}"), None));
        }
        if step_out_ports
            .get(lhs)
            .is_some_and(|ports| ports.contains(rhs))
        {
            return Some((format!("{lhs}.{rhs}"), Some(lhs.to_owned())));
        }
        None
    };

    // Second pass over unique steps: bindings, dependencies, pack resolution, calibration & design gates
    const ALLOWED_STEP_KEYS: &[&str] = &[
        "id",
        "op",
        "in",
        "out",
        "foreach",
        "native",
        "with",
        "where",
        "resources",
    ];
    let mut all_unresolved_bindings: Vec<String> = Vec::new();
    let mut steps_missing_calibration: Vec<String> = Vec::new();
    let mut steps_missing_design: Vec<String> = Vec::new();
    let mut step_inspections: Vec<StepInspection> = Vec::with_capacity(unique_step_records.len());
    let mut step_parents: Vec<BTreeSet<String>> = Vec::with_capacity(unique_step_records.len());

    for (step_id, step_obj) in &unique_step_records {
        for key in step_obj.keys() {
            if !ALLOWED_STEP_KEYS.contains(&key.as_str()) {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "UNKNOWN_STEP_FIELD",
                    format!("Step `{step_id}` has unknown field `{key}`"),
                    Some(step_id.clone()),
                    Some(key.clone()),
                    did_you_mean(key, ALLOWED_STEP_KEYS.iter().copied())
                        .into_iter()
                        .next(),
                    None,
                );
            }
        }

        let op_str = step_obj.get("op").and_then(Value::as_str).unwrap_or("");
        let params_obj = step_obj.get("with").and_then(Value::as_object);
        let in_obj = step_obj.get("in").and_then(Value::as_object);

        let mut depends_on_set: BTreeSet<String> = BTreeSet::new();
        let mut resolved_bindings: BTreeMap<String, String> = BTreeMap::new();
        let mut step_unresolved: Vec<String> = Vec::new();

        if let Some(in_map) = in_obj {
            for (port, ref_val) in in_map {
                if params_obj.is_some_and(|p| p.contains_key(port)) {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "DUPLICATE_INPUT_AND_PARAM",
                        format!("Step `{step_id}` specifies `{port}` in both `in` and `with`"),
                        Some(step_id.clone()),
                        Some(format!("in.{port}")),
                        None,
                        None,
                    );
                }
                let Some(ref_str) = ref_val.as_str() else {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "INVALID_INPUT_BINDING",
                        format!("Step `{step_id}` `in.{port}` must be a reference string"),
                        Some(step_id.clone()),
                        Some(format!("in.{port}")),
                        None,
                        None,
                    );
                    continue;
                };
                if ref_str.contains("${") && !ref_str.trim().ends_with('}') {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "MALFORMED_VARIABLE_BINDING",
                        format!("Step `{step_id}` `in.{port}` has an unclosed `${{...}}` binding `{ref_str}`"),
                        Some(step_id.clone()),
                        Some(format!("in.{port}")),
                        None,
                        None,
                    );
                    step_unresolved.push(ref_str.to_owned());
                    if !all_unresolved_bindings.contains(&ref_str.to_owned()) {
                        all_unresolved_bindings.push(ref_str.to_owned());
                    }
                    continue;
                }
                match resolve_ref_expr(ref_str) {
                    Some((canonical_target, parent_step_opt)) => {
                        resolved_bindings.insert(format!("in.{port}"), canonical_target);
                        if let Some(parent_id) = parent_step_opt {
                            depends_on_set.insert(parent_id);
                        }
                    }
                    None => {
                        let clean_probe = ref_str
                            .trim()
                            .strip_prefix("${")
                            .and_then(|s| s.strip_suffix('}'))
                            .unwrap_or(ref_str.trim());
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "UNRESOLVED_VARIABLE_BINDING",
                            format!("Step `{step_id}` `in.{port}` references unresolved target `{ref_str}`"),
                            Some(step_id.clone()),
                            Some(format!("in.{port}")),
                            did_you_mean(clean_probe, valid_ref_targets.iter().map(String::as_str))
                                .into_iter()
                                .next(),
                            Some("Bind to a declared `inputs.<name>`, `samples`, or `<step_id>.<out_port>`.".to_owned()),
                        );
                        step_unresolved.push(ref_str.to_owned());
                        if !all_unresolved_bindings.contains(&ref_str.to_owned()) {
                            all_unresolved_bindings.push(ref_str.to_owned());
                        }
                    }
                }
            }
        } else {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "MISSING_STEP_IN",
                format!("Step `{step_id}` is missing required `in` mapping"),
                Some(step_id.clone()),
                Some("in".to_owned()),
                None,
                None,
            );
        }

        // Also scan `with` recursively for `${step.output}` variable bindings
        if let Some(with_val) = step_obj.get("with") {
            let mut exprs = Vec::new();
            let mut unclosed = Vec::new();
            extract_template_expressions(with_val, "with", &mut exprs, &mut unclosed);
            for field_path in unclosed {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "MALFORMED_VARIABLE_BINDING",
                    format!("Step `{step_id}` `{field_path}` contains an unclosed `${{` expression"),
                    Some(step_id.clone()),
                    Some(field_path.clone()),
                    None,
                    None,
                );
                step_unresolved.push(field_path.clone());
            }
            for (field_path, expr) in exprs {
                let formatted = format!("${{{expr}}}");
                match resolve_ref_expr(&expr) {
                    Some((canonical_target, parent_step_opt)) => {
                        resolved_bindings.insert(field_path, canonical_target);
                        if let Some(parent_id) = parent_step_opt {
                            depends_on_set.insert(parent_id);
                        }
                    }
                    None => {
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "UNRESOLVED_VARIABLE_BINDING",
                            format!(
                                "Step `{step_id}` `{field_path}` references unresolved variable `{formatted}`"
                            ),
                            Some(step_id.clone()),
                            Some(field_path),
                            did_you_mean(&expr, valid_ref_targets.iter().map(String::as_str))
                                .into_iter()
                                .next(),
                            Some("Ensure `${step.port}` names an existing upstream step ID and declared `out` port.".to_owned()),
                        );
                        step_unresolved.push(formatted.clone());
                        if !all_unresolved_bindings.contains(&formatted) {
                            all_unresolved_bindings.push(formatted);
                        }
                    }
                }
            }
        }

        // Validate `foreach` & `resources.shards`
        if let Some(foreach_str) = step_obj.get("foreach").and_then(Value::as_str) {
            let matched = in_obj.is_some_and(|in_map| {
                in_map.contains_key(foreach_str)
                    || in_map.values().filter_map(Value::as_str).any(|r| {
                        let c = r
                            .trim()
                            .strip_prefix("${")
                            .and_then(|s| s.strip_suffix('}'))
                            .unwrap_or(r.trim());
                        c == foreach_str || c.strip_prefix("inputs.") == Some(foreach_str)
                    })
            });
            if !matched {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_FOREACH",
                    format!("Step `{step_id}` `foreach: {foreach_str}` does not match any bound input in `in`"),
                    Some(step_id.clone()),
                    Some("foreach".to_owned()),
                    None,
                    None,
                );
            }
        } else if step_obj
            .get("resources")
            .and_then(|r| r.get("shards"))
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 1)
        {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "SHARDS_WITHOUT_FOREACH",
                format!("Step `{step_id}` sets `resources.shards > 1` without `foreach`"),
                Some(step_id.clone()),
                Some("resources.shards".to_owned()),
                None,
                None,
            );
        }

        // Validate `native` path & SHA-256 lock
        let mut locked_native: Option<bool> = None;
        if let Some(nat_val) = step_obj.get("native") {
            if let Some(nat_obj) = nat_val.as_object() {
                let nat_path = nat_obj.get("path").and_then(Value::as_str).unwrap_or("");
                if nat_path.is_empty() || validate_relative_name(nat_path).is_err() {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "INVALID_RELATIVE_PATH",
                        format!("Step `{step_id}` `native.path` (`{nat_path}`) is not a safe Vault-relative path"),
                        Some(step_id.clone()),
                        Some("native.path".to_owned()),
                        None,
                        None,
                    );
                }
                match nat_obj.get("sha256") {
                    None | Some(Value::Null) => {
                        locked_native = Some(false);
                        push_finding(
                            &mut findings,
                            InspectSeverity::Warning,
                            "UNLOCKED_NATIVE_RECIPE",
                            format!("Step `{step_id}` `native.sha256` is null (draft mode only; cannot run with `--locked` or `export`)"),
                            Some(step_id.clone()),
                            Some("native.sha256".to_owned()),
                            None,
                            Some("Compute and pin the 64-char lowercase SHA-256 of the native file before locking.".to_owned()),
                        );
                    }
                    Some(Value::String(s)) => {
                        let clean_hex = s.strip_prefix("sha256:").unwrap_or(s.as_str());
                        if !HEX64_LOWER_RE.is_match(clean_hex) {
                            locked_native = Some(false);
                            push_finding(
                                &mut findings,
                                InspectSeverity::Error,
                                "INVALID_DIGEST_PIN",
                                format!("Step `{step_id}` `native.sha256` (`{s}`) is not a valid 64-char lowercase SHA-256 hex digest"),
                                Some(step_id.clone()),
                                Some("native.sha256".to_owned()),
                                None,
                                None,
                            );
                        } else {
                            locked_native = Some(true);
                            if let Some(pv) = opts.project_vault
                                && !nat_path.is_empty()
                                && validate_relative_name(nat_path).is_ok()
                            {
                                match pv.resolve_existing(nat_path) {
                                    Ok(p) => {
                                        if let Ok(bytes) = std::fs::read(p) {
                                            let actual = sha256_hex(&bytes);
                                            if actual != clean_hex {
                                                push_finding(
                                                    &mut findings,
                                                    InspectSeverity::Error,
                                                    "NATIVE_DIGEST_MISMATCH",
                                                    format!("Step `{step_id}` native file `{nat_path}` SHA-256 (`{actual}`) differs from pinned `{clean_hex}`"),
                                                    Some(step_id.clone()),
                                                    Some("native.sha256".to_owned()),
                                                    None,
                                                    None,
                                                );
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        push_finding(
                                            &mut findings,
                                            InspectSeverity::Warning,
                                            "MISSING_NATIVE_FILE",
                                            format!("Step `{step_id}` native file `{nat_path}` was not found in project Vault"),
                                            Some(step_id.clone()),
                                            Some("native.path".to_owned()),
                                            None,
                                            None,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Some(_) => {
                        locked_native = Some(false);
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "INVALID_DIGEST_PIN",
                            format!("Step `{step_id}` `native.sha256` must be a 64-char hex string or null"),
                            Some(step_id.clone()),
                            Some("native.sha256".to_owned()),
                            None,
                            None,
                        );
                    }
                }
            }
        }

        // Resolve `op` (`<app>.<cap>/<major>`) against `packs`, validate `with` args, and enforce
        // calibration & inferential study-design preflight checks
        let mut resolved_app: Option<String> = None;
        let mut resolved_tool: Option<String> = None;
        let mut requires_calibration = false;
        let mut calibration_supplied = false;
        let mut requires_design = false;
        let mut design_supplied = false;

        if let Some((cap_full, major)) = op_str.split_once('/')
            && let Some((app_id, _)) = cap_full.split_once('.')
        {
            resolved_app = Some(app_id.to_owned());
            if major != "1" {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "UNSUPPORTED_OP_VERSION",
                    format!("Step `{step_id}` operation `{op_str}` requests major version `{major}` (only `/1` is supported)"),
                    Some(step_id.clone()),
                    Some("op".to_owned()),
                    None,
                    None,
                );
            }
            if !pinned_versions.contains_key(app_id)
                && !engine_pins.iter().any(|ep| ep.engine == app_id)
            {
                push_finding(
                    &mut findings,
                    InspectSeverity::Warning,
                    "UNPINNED_ENGINE",
                    format!("Step `{step_id}` uses engine `{app_id}`, which is not pinned in `engines`"),
                    Some(step_id.clone()),
                    Some("op".to_owned()),
                    None,
                    Some(format!("Add `{app_id}: \"<version>\"` to `engines` for reproducible execution.")),
                );
            }

            if let Some(pack) = packs.get(app_id) {
                if let Some(cap) = pack.capabilities.iter().find(|c| c.id == cap_full) {
                    resolved_tool = Some(cap.tool.clone());

                    if step_obj.get("native").is_some() && cap.replays_native != Some(true) {
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "NATIVE_REPLAY_UNSUPPORTED",
                            format!("Step `{step_id}` attaches `native`, but `{cap_full}` does not support native replay"),
                            Some(step_id.clone()),
                            Some("native".to_owned()),
                            None,
                            None,
                        );
                    }
                    if !matches!(cap.effect.as_str(), "read" | "compute") {
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "APPROVAL_REQUIRED_IN_RECIPE",
                            format!("Step `{step_id}` calls `{cap_full}` (`effect: {}`), which requires interactive approval and cannot run unattended in a recipe", cap.effect),
                            Some(step_id.clone()),
                            Some("op".to_owned()),
                            None,
                            None,
                        );
                    }

                    // Validate static `with` parameters against capability's closed inputSchema
                    // (filtering out template-interpolated values only for type checking while still
                    // checking every key name against known properties!)
                    let mut schema_props = BTreeMap::new();
                    collect_schema_properties(&cap.input_schema, &mut schema_props);
                    if let Some(p_map) = params_obj {
                        let mut static_params = Map::new();
                        for (k, v) in p_map {
                            if contains_template_syntax(v) {
                                if !schema_props.contains_key(k.as_str())
                                    && cap.input_schema.get("patternProperties").is_none()
                                {
                                    push_finding(
                                        &mut findings,
                                        InspectSeverity::Error,
                                        "UNKNOWN_STEP_ARGUMENT",
                                        format!("Step `{step_id}` passes unknown parameter `with.{k}` to `{cap_full}`"),
                                        Some(step_id.clone()),
                                        Some(format!("with.{k}")),
                                        did_you_mean(k, schema_props.keys().copied())
                                            .into_iter()
                                            .next(),
                                        None,
                                    );
                                }
                            } else {
                                static_params.insert(k.clone(), v.clone());
                            }
                        }
                        let mut partial = json!({"type": "object", "additionalProperties": false});
                        for field in ["properties", "patternProperties", "$defs", "definitions"] {
                            if let Some(value) = cap.input_schema.get(field) {
                                partial[field] = value.clone();
                            }
                        }
                        if let Err(arg_err) = validate_args(&partial, &Value::Object(static_params))
                        {
                            push_finding(
                                &mut findings,
                                InspectSeverity::Error,
                                "INVALID_STEP_ARGUMENTS",
                                format!("Step `{step_id}` `with` arguments invalid for `{cap_full}`: {}", arg_err.message),
                                Some(step_id.clone()),
                                Some("with".to_owned()),
                                arg_err.did_you_mean.into_iter().next(),
                                None,
                            );
                        }
                    }

                    // Calibration preflight check
                    let schema_has_cal = schema_props.keys().any(|k| is_scale_param_name(k));
                    let schema_requires_cal = cap
                        .input_schema
                        .get("required")
                        .and_then(Value::as_array)
                        .is_some_and(|reqs| {
                            reqs.iter()
                                .filter_map(Value::as_str)
                                .any(is_scale_param_name)
                        });
                    let consumes_requires_cal = pack.consumes.iter().any(|c| {
                        c.get("requires")
                            .and_then(Value::as_array)
                            .is_some_and(|reqs| {
                                reqs.iter()
                                    .filter_map(Value::as_str)
                                    .any(is_scale_param_name)
                            })
                    });
                    requires_calibration =
                        schema_has_cal && (consumes_requires_cal || schema_requires_cal);

                    if let Some(p_map) = params_obj {
                        for (k, v) in p_map {
                            if is_scale_param_name(k) {
                                if let Some(n) = v.as_f64() {
                                    if n.is_finite() && n > 0.0 {
                                        calibration_supplied = true;
                                    } else {
                                        push_finding(
                                            &mut findings,
                                            InspectSeverity::Error,
                                            "INVALID_CALIBRATION_INPUT",
                                            format!("Step `{step_id}` sets non-positive calibration `with.{k} = {v}`"),
                                            Some(step_id.clone()),
                                            Some(format!("with.{k}")),
                                            None,
                                            Some("Provide a strictly positive physical scale (e.g. `um_per_px: 0.325`).".to_owned()),
                                        );
                                    }
                                } else if v.as_str().is_some_and(|s| s.contains("${")) {
                                    calibration_supplied = true;
                                } else {
                                    push_finding(
                                        &mut findings,
                                        InspectSeverity::Error,
                                        "INVALID_CALIBRATION_INPUT",
                                        format!("Step `{step_id}` sets non-numeric calibration `with.{k}`"),
                                        Some(step_id.clone()),
                                        Some(format!("with.{k}")),
                                        None,
                                        Some("Provide a strictly positive numeric physical scale (e.g. `um_per_px: 0.325`).".to_owned()),
                                    );
                                }
                            }
                        }
                    }
                    if !calibration_supplied && let Some(in_map) = in_obj {
                        calibration_supplied = in_map
                            .keys()
                            .any(|port| is_scale_param_name(port) || plain_ident(port) == "calibration");
                    }

                    if requires_calibration && !calibration_supplied {
                        steps_missing_calibration.push(step_id.clone());
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "MISSING_CALIBRATION_INPUT",
                            format!("Step `{step_id}` (`{cap_full}`) requires explicit spatial calibration (`um_per_px` / `px_per_um`), but none is provided in `with` or `in`"),
                            Some(step_id.clone()),
                            Some("with.um_per_px".to_owned()),
                            None,
                            Some("Specify `um_per_px` (or `px_per_um`) explicitly in `with:` — never rely on an assumed default pixel scale.".to_owned()),
                        );
                    }

                    // Inferential study-design (`design.v1`) preflight check
                    requires_design = capability_requires_design(app_id, cap, params_obj);
                    let step_binds_design = in_obj.is_some_and(|in_map| {
                        in_map.iter().any(|(port, rval)| {
                            matches!(
                                plain_ident(port).as_str(),
                                "design" | "designpath" | "studydesign"
                            ) || rval.as_str().is_some_and(|rs| {
                                let clean = rs
                                    .trim()
                                    .strip_prefix("${")
                                    .and_then(|s| s.strip_suffix('}'))
                                    .unwrap_or(rs.trim());
                                (clean == "samples" && has_global_design)
                                    || clean
                                        .strip_prefix("inputs.")
                                        .is_some_and(|iname| design_input_names.contains(iname))
                            })
                        })
                    });
                    let step_param_design = params_obj.is_some_and(|p_map| {
                        ["design", "designPath", "design_path", "studyDesign"]
                            .iter()
                            .any(|k| p_map.get(*k).is_some_and(|v| !v.is_null()))
                    });
                    design_supplied = has_global_design || step_binds_design || step_param_design;

                    if requires_design && !design_supplied {
                        steps_missing_design.push(step_id.clone());
                        push_finding(
                            &mut findings,
                            InspectSeverity::Error,
                            "MISSING_DESIGN_INPUT",
                            format!("Step `{step_id}` (`{cap_full}`) performs inferential statistics requiring a confirmed `design.v1` study design, but no design input is bound"),
                            Some(step_id.clone()),
                            Some("samples".to_owned()),
                            None,
                            Some("Set top-level `samples: design.json` (confirmed `design.v1`), bind a design input in `in:`, or pass `--design <design.json>`.".to_owned()),
                        );
                    }
                } else {
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "UNKNOWN_CAPABILITY",
                        format!("Step `{step_id}` references unknown capability `{cap_full}` in pack `{app_id}`"),
                        Some(step_id.clone()),
                        Some("op".to_owned()),
                        did_you_mean(cap_full, pack.capabilities.iter().map(|c| c.id.as_str()))
                            .into_iter()
                            .next(),
                        None,
                    );
                }
            } else {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "UNKNOWN_PACK",
                    format!("Step `{step_id}` references uninstalled or unknown pack `{app_id}`"),
                    Some(step_id.clone()),
                    Some("op".to_owned()),
                    did_you_mean(app_id, packs.keys().map(String::as_str))
                        .into_iter()
                        .next(),
                    None,
                );
            }
        } else {
            push_finding(
                &mut findings,
                InspectSeverity::Error,
                "INVALID_STEP_OP",
                format!("Step `{step_id}` `op` (`{op_str}`) must match `<app>.<capability>/1`"),
                Some(step_id.clone()),
                Some("op".to_owned()),
                None,
                None,
            );
        }

        let depends_on: Vec<String> = depends_on_set.iter().cloned().collect();
        step_parents.push(depends_on_set);
        step_inspections.push(StepInspection {
            id: step_id.clone(),
            op: op_str.to_owned(),
            app: resolved_app,
            tool: resolved_tool,
            depends_on,
            resolved_bindings,
            unresolved_bindings: step_unresolved,
            requires_calibration,
            calibration_supplied,
            requires_design,
            design_supplied,
            locked_native,
        });
    }

    // Validate top-level `outputs`
    if let Some(outputs_arr) = root_obj.get("outputs").and_then(Value::as_array) {
        for (idx, out_val) in outputs_arr.iter().enumerate() {
            let Some(out_str) = out_val.as_str() else {
                push_finding(
                    &mut findings,
                    InspectSeverity::Error,
                    "INVALID_RECIPE_OUTPUT",
                    format!("`outputs[{idx}]` must be a `<step>.<port>` string"),
                    None,
                    Some(format!("outputs[{idx}]")),
                    None,
                    None,
                );
                continue;
            };
            match resolve_ref_expr(out_str) {
                Some((_, Some(_))) => {}
                _ => {
                    let clean_probe = out_str
                        .trim()
                        .strip_prefix("${")
                        .and_then(|s| s.strip_suffix('}'))
                        .unwrap_or(out_str.trim());
                    push_finding(
                        &mut findings,
                        InspectSeverity::Error,
                        "UNRESOLVED_OUTPUT_BINDING",
                        format!("Recipe output `{out_str}` does not resolve to any `<step>.<out_port>`"),
                        None,
                        Some(format!("outputs[{idx}]")),
                        did_you_mean(clean_probe, valid_ref_targets.iter().map(String::as_str))
                            .into_iter()
                            .next(),
                        None,
                    );
                    if !all_unresolved_bindings.contains(&out_str.to_owned()) {
                        all_unresolved_bindings.push(out_str.to_owned());
                    }
                }
            }
        }
    }

    // Kahn's algorithm for deterministic acyclic topological order & exact cycle isolation
    let step_index: HashMap<&str, usize> = unique_step_records
        .iter()
        .enumerate()
        .map(|(i, (id, _))| (id.as_str(), i))
        .collect();
    let n_steps = unique_step_records.len();
    let mut in_degree = vec![0usize; n_steps];
    let mut adj = vec![Vec::<usize>::new(); n_steps];

    for (child_idx, parents) in step_parents.iter().enumerate() {
        for parent_id in parents {
            if let Some(&parent_idx) = step_index.get(parent_id.as_str()) {
                in_degree[child_idx] += 1;
                adj[parent_idx].push(child_idx);
            }
        }
    }

    let mut ready: BTreeSet<usize> = (0..n_steps).filter(|&i| in_degree[i] == 0).collect();
    let mut execution_order = Vec::with_capacity(n_steps);
    while let Some(idx) = ready.pop_first() {
        execution_order.push(unique_step_records[idx].0.clone());
        for &child in &adj[idx] {
            in_degree[child] -= 1;
            if in_degree[child] == 0 {
                ready.insert(child);
            }
        }
    }

    let acyclic = execution_order.len() == n_steps;
    let mut cycle_steps = Vec::new();
    if !acyclic {
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg > 0 {
                cycle_steps.push(unique_step_records[idx].0.clone());
            }
        }
        push_finding(
            &mut findings,
            InspectSeverity::Error,
            "DAG_CYCLE_DETECTED",
            format!(
                "Recipe step dependency graph contains a cycle involving: {}",
                cycle_steps.join(" -> ")
            ),
            cycle_steps.first().cloned(),
            Some("steps".to_owned()),
            None,
            Some("Break the circular input/variable dependency so steps form a directed acyclic graph.".to_owned()),
        );
    }

    finish(
        findings,
        project_id,
        project_title,
        acyclic,
        execution_order,
        cycle_steps,
        duplicate_step_ids,
        all_unresolved_bindings,
        steps_missing_calibration,
        steps_missing_design,
        engine_pins,
        step_inspections,
    )
}

/// Format a [`RecipeInspection`] into a concise human-readable DAG & preflight summary.
pub fn format_recipe_inspection_human(report: &RecipeInspection) -> String {
    let mut out = String::new();
    let status = if report.ok { "PASS" } else { "FAIL" };
    writeln!(
        out,
        "OSI Recipe Preflight Inspection [{status}] ({}, sha256={})",
        report.format.to_ascii_uppercase(),
        &report.recipe_sha256[..12.min(report.recipe_sha256.len())]
    )
    .unwrap();
    if let Some(pid) = &report.project_id {
        writeln!(
            out,
            "Project: {pid}{}",
            report
                .project_title
                .as_deref()
                .map(|t| format!(" — {t}"))
                .unwrap_or_default()
        )
        .unwrap();
    }
    if report.acyclic {
        writeln!(
            out,
            "Topological Order ({} steps): {}",
            report.execution_order.len(),
            if report.execution_order.is_empty() {
                "(none)".to_owned()
            } else {
                report.execution_order.join(" -> ")
            }
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "Topological Order: CYCLE DETECTED [{}]",
            report.cycle_steps.join(", ")
        )
        .unwrap();
    }

    if !report.engine_pins.is_empty() {
        writeln!(out, "Engine Pins:").unwrap();
        for ep in &report.engine_pins {
            let tag = if ep.valid_format && ep.matches_installed {
                "ok"
            } else if !ep.valid_format {
                "INVALID_PIN"
            } else {
                "MISMATCH/UNCHECKED"
            };
            writeln!(out, "  - {}: {} [{}]", ep.engine, ep.raw_pin, tag).unwrap();
        }
    }

    if !report.findings.is_empty() {
        writeln!(
            out,
            "Findings ({} errors, {} warnings):",
            report.error_count, report.warning_count
        )
        .unwrap();
        for f in &report.findings {
            let sev = match f.severity {
                InspectSeverity::Error => "ERROR",
                InspectSeverity::Warning => "WARN",
            };
            let loc = match (&f.step_id, &f.field) {
                (Some(s), Some(fl)) => format!(" (step={s}, field={fl})"),
                (Some(s), None) => format!(" (step={s})"),
                (None, Some(fl)) => format!(" (field={fl})"),
                (None, None) => String::new(),
            };
            writeln!(out, "  [{sev}] {}{loc}: {}", f.code, f.message).unwrap();
            if let Some(dym) = &f.did_you_mean {
                writeln!(out, "         did you mean: {dym}").unwrap();
            }
            if let Some(rem) = &f.remediation {
                writeln!(out, "         fix: {rem}").unwrap();
            }
        }
    }
    out.trim_end().to_owned()
}
