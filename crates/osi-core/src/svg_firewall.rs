//! Rebuild a static SVG subset from an allowlist.
//!
//! Scripts, event handlers, links, external resources, animation, metadata, processing
//! instructions and entities never reach the output. Visual features that cannot be kept safely
//! (`<switch>`, `<filter>`, complex CSS...) are listed in [`SanitizedSvg::dropped_visuals`], so a
//! caller can refuse the figure instead of silently changing what it shows.
use crate::{OsiError, Result, canonical::sha256_hex};
use regex::Regex;
use roxmltree::{Document, Node, NodeId, ParsingOptions};
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    fmt::Write,
    sync::LazyLock,
};

const SVG: &str = "http://www.w3.org/2000/svg";
const XLINK: &str = "http://www.w3.org/1999/xlink";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const MAX_DEPTH: usize = 128;
const MAX_USE_NODES: usize = 1_000_000;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedSvg {
    pub clean: String,
    pub raw_sha256: String,
    pub clean_sha256: String,
    /// Visual features removed from the figure, as fixed names. Never echoes document text.
    pub dropped_visuals: Vec<String>,
    /// The figure embeds PNG or JPEG pixels.
    pub has_raster: bool,
}

fn invalid() -> OsiError {
    OsiError::invalid("Invalid or unsupported SVG")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Presentation and geometry names, valid as attributes and as CSS properties.
#[rustfmt::skip]
const ATTRIBUTES: &[&str] = &[
    "viewBox", "preserveAspectRatio", "width", "height", "x", "y", "dx", "dy", "x1", "y1", "x2",
    "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy", "fr", "points", "d", "transform", "fill",
    "opacity", "stroke", "stroke-width", "stroke-opacity", "fill-opacity", "fill-rule",
    "stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "stroke-dasharray",
    "stroke-dashoffset", "font-size", "font-family", "font-style", "font-weight", "font-stretch",
    "font-variant", "text-anchor", "dominant-baseline", "alignment-baseline", "baseline-shift",
    "letter-spacing", "word-spacing", "text-decoration", "textLength", "lengthAdjust", "rotate",
    "writing-mode", "offset", "stop-color", "stop-opacity", "gradientUnits", "gradientTransform",
    "spreadMethod", "clip-path", "clip-rule", "clipPathUnits", "color", "display", "visibility",
    "overflow", "paint-order", "vector-effect", "shape-rendering", "text-rendering",
    "image-rendering",
];
#[rustfmt::skip]
const CSS_ONLY: &[&str] = &[
    "font", "line-height", "white-space", "mix-blend-mode", "isolation", "font-variant-numeric",
    "font-feature-settings", "font-kerning", "text-transform", "background", "background-color",
];
/// Names that never change a static picture. Every other unknown name is reported, because
/// ignoring it could alter the figure without a trace.
#[rustfmt::skip]
const HARMLESS: &[&str] = &[
    "id", "class", "role", "version", "baseProfile", "lang", "tabindex", "focusable", "cursor",
    "pointer-events", "user-select", "transition", "enable-background", "zoomAndPan",
    "contentScriptType", "contentStyleType", "shape-inside", "stroke-dashadjust",
];

fn harmless(name: &str, value: &str) -> bool {
    HARMLESS.contains(&name)
        || ["on", "data-", "aria-", "-"]
            .iter()
            .any(|p| name.starts_with(p))
        || (matches!(name, "filter" | "mask" | "marker") || name.starts_with("marker-"))
            && value == "none"
}
#[rustfmt::skip]
const ELEMENTS: &[&str] = &[
    "svg", "g", "defs", "path", "rect", "line", "circle", "ellipse", "polygon", "polyline",
    "text", "tspan", "clipPath", "linearGradient", "radialGradient", "stop", "use", "image",
];
#[rustfmt::skip]
const NON_VISUAL: &[&str] = &[
    "script", "metadata", "title", "desc", "style", "animate", "animateTransform",
    "animateMotion", "animateColor", "set", "handler",
];
#[rustfmt::skip]
const UNSUPPORTED_ELEMENTS: &[&str] = &[
    "switch", "foreignObject", "filter", "mask", "pattern", "marker", "symbol", "textPath",
];

fn local_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn safe_value(name: &str, value: &str) -> bool {
    static PAINT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^url\(#([A-Za-z0-9_.-]+)\)( none)?$").unwrap());
    static COLOR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(rgba?|hsla?)\([0-9 ,.%]+\)$").unwrap());
    if value.contains(['\\', ':', ';', '@', '!', '<', '{', '}'])
        || value.chars().any(char::is_control)
        || value.contains("/*")
        || (value.contains('/') && name != "font")
        || value.matches('"').count() % 2 != 0
        || value.matches('\'').count() % 2 != 0
    {
        return false;
    }
    if PAINT.is_match(value) {
        return matches!(name, "fill" | "stroke" | "clip-path");
    }
    let lower = value.to_ascii_lowercase();
    if lower.contains("url") || lower.contains("expression") {
        return false;
    }
    !value.contains(['(', ')'])
        || matches!(name, "transform" | "gradientTransform")
        || COLOR.is_match(&lower)
}

/// Keep allowed declarations in source order, so CSS precedence is unchanged.
fn declarations(css: &str, dropped: &mut BTreeSet<String>) -> Vec<String> {
    let mut kept = Vec::new();
    for item in css.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((name, value)) = item.split_once(':') else {
            dropped.insert("style".into());
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        // CSS allows raw newlines between tokens.
        let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
        if (ATTRIBUTES.contains(&name.as_str()) || CSS_ONLY.contains(&name.as_str()))
            && safe_value(&name, &value)
        {
            kept.push(format!("{name}: {value}"));
        } else if !harmless(&name, &value) {
            dropped.insert("style".into());
        }
    }
    kept
}

struct Rule<'a> {
    selector: &'a str,
    css: Vec<String>,
}

impl Rule<'_> {
    /// 0 universal, 1 element, 2 class, 3 id.
    fn specificity(&self) -> usize {
        match self.selector.as_bytes()[0] {
            b'*' => 0,
            b'.' => 2,
            b'#' => 3,
            _ => 1,
        }
    }
    fn matches(&self, node: Node<'_, '_>) -> bool {
        match self.specificity() {
            0 => true,
            2 => node
                .attribute("class")
                .is_some_and(|c| c.split_ascii_whitespace().any(|c| c == &self.selector[1..])),
            3 => node.attribute("id") == Some(&self.selector[1..]),
            _ => node.tag_name().name() == self.selector,
        }
    }
}

/// Resolve `*`, `tag`, `.class` and `#id` rules. They are inlined, so no stylesheet can leak into a
/// host page. Anything more complex is reported as dropped.
fn stylesheet<'a>(css: &'a str, rules: &mut Vec<Rule<'a>>, dropped: &mut BTreeSet<String>) {
    static BLOCK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\s*([^{}]+)\{([^{}]*)\}\s*").unwrap());
    static SIMPLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\*|[.#]?[A-Za-z][A-Za-z0-9_-]*)$").unwrap());
    let mut end = 0;
    for block in BLOCK.captures_iter(css) {
        let whole = block.get(0).unwrap();
        if whole.start() != end {
            break;
        }
        end = whole.end();
        let body = declarations(block.get(2).unwrap().as_str(), dropped);
        for selector in block.get(1).unwrap().as_str().split(',').map(str::trim) {
            if SIMPLE.is_match(selector) {
                rules.push(Rule {
                    selector,
                    css: body.clone(),
                });
            } else {
                dropped.insert("style".into());
            }
        }
    }
    if !css[end..].trim().is_empty() {
        dropped.insert("style".into());
    }
}

struct Writer<'a, 'i> {
    out: String,
    dropped: BTreeSet<String>,
    rules: Vec<Rule<'a>>,
    ids: HashMap<&'a str, Node<'a, 'i>>,
    use_cost: HashMap<NodeId, usize>,
    use_nodes: usize,
    has_raster: bool,
}

/// Node count of a `<use>` target, or 0 when it nests another `<use>` (expansion bomb).
fn expansion(target: Node<'_, '_>) -> usize {
    let mut count = 0;
    for node in target.descendants().filter(Node::is_element) {
        if node.tag_name().name() == "use" {
            return 0;
        }
        count += 1;
    }
    count
}

fn embedded_raster(uri: &str) -> Option<String> {
    let compact: String = uri.split_ascii_whitespace().collect();
    let body = compact
        .strip_prefix("data:image/png;base64,iVBORw0KGgo")
        .or_else(|| compact.strip_prefix("data:image/jpeg;base64,/9j/"))?;
    body.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        .then_some(compact)
}

impl<'a, 'i> Writer<'a, 'i> {
    fn href(&mut self, node: Node<'a, 'i>, name: &str) -> Result<Option<String>> {
        let href = node
            .attribute("href")
            .or_else(|| node.attribute((XLINK, "href")))
            .unwrap_or_default();
        if name == "image" {
            let image = embedded_raster(href);
            self.has_raster |= image.is_some();
            return Ok(image);
        }
        let Some(target) = href.strip_prefix('#').filter(|id| local_id(id)) else {
            return Ok(None);
        };
        let Some(&found) = self.ids.get(target) else {
            return Ok(None);
        };
        let cost = *self
            .use_cost
            .entry(found.id())
            .or_insert_with(|| expansion(found));
        self.use_nodes += cost;
        if self.use_nodes > MAX_USE_NODES {
            return Err(invalid());
        }
        Ok((cost > 0).then(|| href.to_owned()))
    }

    fn emit(&mut self, node: Node<'a, 'i>, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(invalid());
        }
        let tag = node.tag_name();
        if tag.namespace().is_some_and(|ns| ns != SVG) {
            return Ok(()); // Editor data such as sodipodi:namedview.
        }
        let in_text = node
            .parent()
            .is_some_and(|p| matches!(p.tag_name().name(), "text" | "tspan"));
        let name = match tag.name() {
            // Keep linked artwork, drop the link.
            "a" if in_text => "tspan",
            "a" => "g",
            name if ELEMENTS.contains(&name) => name,
            name => {
                if UNSUPPORTED_ELEMENTS.contains(&name) {
                    self.dropped.insert(name.into());
                } else if !NON_VISUAL.contains(&name) {
                    self.dropped.insert("unknown-element".into());
                }
                return Ok(());
            }
        };
        let mut href = None;
        if matches!(name, "use" | "image") {
            href = self.href(node, name)?;
            if href.is_none() {
                self.dropped.insert(name.into());
                return Ok(());
            }
        }
        write!(self.out, "<{name}").unwrap();
        if depth == 0 {
            write!(self.out, " xmlns=\"{SVG}\" xmlns:xlink=\"{XLINK}\"").unwrap();
        }
        if let Some(href) = href {
            write!(self.out, " xlink:href=\"{href}\"").unwrap();
        }
        let mut inline = "";
        for a in node.attributes() {
            let (key, value) = (a.name(), a.value());
            if a.namespace() == Some(XML) && key == "space" && value == "preserve" {
                self.out.push_str(" xml:space=\"preserve\"");
            }
            if a.namespace().is_some() {
                continue;
            }
            if key == "style" {
                inline = value;
            } else if (key == "id" && local_id(value))
                || (ATTRIBUTES.contains(&key) && safe_value(key, value))
            {
                write!(self.out, " {key}=\"{}\"", escape(value)).unwrap();
            } else if key != "href" && !harmless(key, value) {
                self.dropped.insert("attribute".into());
            }
        }
        let mut css: Vec<String> = self
            .rules
            .iter()
            .filter(|rule| rule.matches(node))
            .flat_map(|rule| rule.css.iter().cloned())
            .collect();
        css.extend(declarations(inline, &mut self.dropped));
        if !css.is_empty() {
            write!(self.out, " style=\"{}\"", escape(&css.join("; "))).unwrap();
        }
        self.out.push('>');
        for child in node.children() {
            if child.is_element() {
                self.emit(child, depth + 1)?;
            } else if child.is_text() && matches!(name, "text" | "tspan") {
                self.out.push_str(&escape(child.text().unwrap_or_default()));
            }
        }
        write!(self.out, "</{name}>").unwrap();
        Ok(())
    }
}

pub fn sanitize_svg(bytes: impl AsRef<[u8]>) -> Result<SanitizedSvg> {
    let bytes = bytes.as_ref();
    let svg = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    // A bare DOCTYPE is common (matplotlib, Illustrator) and inert. Entities are not, so any entity
    // declaration keeps DTD support off and the parser rejects the file.
    let options = ParsingOptions {
        allow_dtd: !svg.contains("<!ENTITY"),
        nodes_limit: 500_000,
        ..Default::default()
    };
    let doc = Document::parse_with_options(svg, options).map_err(|_| invalid())?;
    let root = doc.root_element();
    if root.tag_name().name() != "svg" || root.tag_name().namespace().is_some_and(|ns| ns != SVG) {
        return Err(invalid());
    }
    let mut writer = Writer {
        out: String::with_capacity(svg.len()),
        dropped: BTreeSet::new(),
        rules: Vec::new(),
        ids: HashMap::new(),
        use_cost: HashMap::new(),
        use_nodes: 0,
        has_raster: false,
    };
    for node in root.descendants().filter(Node::is_element) {
        if let Some(id) = node.attribute("id") {
            writer.ids.entry(id).or_insert(node);
        }
        if node.tag_name().name() == "style" {
            for text in node.children().filter_map(|n| n.text()) {
                stylesheet(text, &mut writer.rules, &mut writer.dropped);
            }
        }
    }
    writer.rules.sort_by_key(Rule::specificity);
    writer.emit(root, 0)?;
    let clean = writer.out;
    Ok(SanitizedSvg {
        raw_sha256: sha256_hex(bytes),
        clean_sha256: sha256_hex(&clean),
        clean,
        dropped_visuals: writer.dropped.into_iter().collect(),
        has_raster: writer.has_raster,
    })
}
