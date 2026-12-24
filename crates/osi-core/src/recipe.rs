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
    vault::{Vault, validate_relative_name},
};
use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle, StrInput};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Write,
    fs::File,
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
            if source != Reference::Samples && tool.input_schema["properties"].get(port).is_none() {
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

    /// The `--locked` check: every native recipe has a SHA-256 and the file still matches it.
    pub fn check_locked(&self, project: &Vault) -> Result<()> {
        for step in &self.steps {
            let Some(native) = &step.native else { continue };
            let Some(expected) = &native.sha256 else {
                return Err(at(
                    &step.id,
                    ErrorCode::ReplayUnsupported,
                    "native recipe has no sha256, so it is only a draft",
                ));
            };
            let mut file = File::open(project.resolve_existing(&native.path)?)?;
            let mut digest = Sha256::new();
            std::io::copy(&mut file, &mut digest)?;
            if hex::encode(digest.finalize()) != *expected {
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
                write!(submit, " --mem={}M", (gb * 1024.0).ceil() as u64).unwrap();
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
