//! Every class a template names is one the stylesheet defines.
//!
//! Tailwind writes a rule only for the utilities it recognises in the templates, so a
//! class it does not know (`btn`, `badge`, a typo, a component class nobody wrote)
//! renders unstyled, and every golden still passes: the markup is what the golden
//! expected. [`assert_template_classes_defined`] reads the templates and the built
//! stylesheet and fails on each class no selector defines, except the ones an
//! allowlist names: hooks for scripts and tests (`js-*`, `data-*` targets written as
//! classes) that no rule styles on purpose.
//!
//! A class is read from each `class="…"` or `class='…'` attribute. Askama blocks
//! (`{% … %}`) are removed first, so classes inside an `{% if %}` count and the
//! condition's words do not; a class built around an expression
//! (`owt-alert-{{ level }}`) is skipped, as no single name can be checked.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex::Regex;

/// A class a template uses that no selector in the stylesheet defines.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Undefined {
    /// The template, as found under the directory passed.
    pub template: PathBuf,
    /// The class.
    pub class: String,
}

/// Every class a selector in `css` names, unescaped (`.md\:flex` is `md:flex`).
/// It over-collects rather than misses: a `.5rem` in a declaration adds `5rem`,
/// which only means one more name counts as defined.
#[must_use]
pub fn css_classes(css: &str) -> BTreeSet<String> {
    let css = Regex::new(r"(?s)/\*.*?\*/")
        .expect("comment pattern")
        .replace_all(css, "");
    let mut out = BTreeSet::new();
    let mut chars = css.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '.' {
            continue;
        }
        let mut name = String::new();
        while let Some(&n) = chars.peek() {
            if n == '\\' {
                chars.next();
                if let Some(escaped) = chars.next() {
                    name.push(escaped);
                }
            } else if n.is_alphanumeric() || n == '-' || n == '_' || !n.is_ascii() {
                name.push(n);
                chars.next();
            } else {
                break;
            }
        }
        if !name.is_empty() {
            out.insert(name);
        }
    }
    out
}

/// Every class `template`'s `class` attributes name (see the module docs).
#[must_use]
pub fn template_classes(template: &str) -> BTreeSet<String> {
    // An expression becomes a marker that spoils the token it touches; a block
    // (`{% if … %}`) writes nothing, so it becomes a space.
    const EXPR: char = '\u{1}';
    let blocks = Regex::new(r"(?s)\{#.*?#\}|\{%.*?%\}").expect("block pattern");
    let exprs = Regex::new(r"(?s)\{\{.*?\}\}").expect("expression pattern");
    let attr =
        Regex::new(r#"(?:^|[\s"'])class\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("class pattern");
    let text = blocks.replace_all(template, " ");
    let text = exprs.replace_all(&text, EXPR.to_string().as_str());
    let mut out = BTreeSet::new();
    for cap in attr.captures_iter(&text) {
        let value = cap.get(1).or_else(|| cap.get(2)).map_or("", |m| m.as_str());
        for token in value.split_whitespace() {
            if !token.contains(EXPR) {
                out.insert(token.to_owned());
            }
        }
    }
    out
}

/// Whether `allow` names `class`: an entry is a class, or a prefix ending in `*`.
fn allowed(class: &str, allow: &[&str]) -> bool {
    allow.iter().any(|a| match a.strip_suffix('*') {
        Some(prefix) => class.starts_with(prefix),
        None => *a == class,
    })
}

/// Each class the `.html`, `.svg` and `.xml` templates under `templates` use that
/// `stylesheet` (the built CSS, not Tailwind's input) does not define and `allow`
/// does not name, sorted by template then class. Paths are relative to the crate
/// under test.
///
/// # Panics
/// If `templates` holds no template, or `stylesheet` can't be read: a mistyped path,
/// or a stylesheet not built yet, is not a pass.
#[must_use]
pub fn undefined_classes(
    templates: impl AsRef<Path>,
    stylesheet: impl AsRef<Path>,
    allow: &[&str],
) -> Vec<Undefined> {
    let stylesheet = stylesheet.as_ref();
    let css = std::fs::read_to_string(stylesheet).unwrap_or_else(|e| {
        panic!(
            "{}: {e} (build the stylesheet first, e.g. `just css`)",
            stylesheet.display()
        )
    });
    let defined = css_classes(&css);
    let templates = templates.as_ref();
    let files = crate::assets::files(templates, &["html", "svg", "xml"]);
    assert!(
        !files.is_empty(),
        "{}: no templates to check",
        templates.display()
    );
    let mut out = Vec::new();
    for file in files {
        let text =
            std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        for class in template_classes(&text) {
            if !defined.contains(&class) && !allowed(&class, allow) {
                out.push(Undefined {
                    template: file.clone(),
                    class,
                });
            }
        }
    }
    out.sort();
    out
}

/// Fails, listing each one, when a template under `templates` uses a class that
/// `stylesheet` does not define and `allow` does not name (see
/// [`undefined_classes`]).
pub fn assert_template_classes_defined(
    templates: impl AsRef<Path>,
    stylesheet: impl AsRef<Path>,
    allow: &[&str],
) {
    let stylesheet = stylesheet.as_ref();
    let undefined = undefined_classes(templates, stylesheet, allow);
    assert!(
        undefined.is_empty(),
        "classes {} does not define (style them, fix the name, or allow a script hook):\n{}",
        stylesheet.display(),
        undefined
            .iter()
            .map(|u| format!("  {}: {}", u.template.display(), u.class))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn css_classes_are_unescaped_and_comments_skipped() {
        let css = r".btn,.md\:flex>a:hover{color:red}/* .ghost */@media(width>=40rem){.w-1\/2{width:50%}}.owt-alert.owt-alert-info{}";
        let got = css_classes(css);
        for want in ["btn", "md:flex", "w-1/2", "owt-alert", "owt-alert-info"] {
            assert!(got.contains(want), "{want} in {got:?}");
        }
        assert!(!got.contains("ghost"), "{got:?}");
    }

    #[test]
    fn template_classes_skip_expressions_and_block_words() {
        let html = r#"<div class="card {% if wide %}card-wide{% else %} card-narrow{% endif %}">
<p class='note'>x</p><span class="owt-alert-{{ level }} js-close {{ extra }}"></span>
<a data-class="nope" href="?class=no">y</a>{# class="commented" #}</div>"#;
        let got: Vec<_> = template_classes(html).into_iter().collect();
        assert_eq!(
            got,
            ["card", "card-narrow", "card-wide", "js-close", "note"]
        );
    }

    #[test]
    fn undefined_classes_honour_the_allowlist() {
        let d = std::env::temp_dir().join(format!("owt-test-css-{}", std::process::id()));
        std::fs::create_dir_all(d.join("templates/part")).unwrap();
        std::fs::write(
            d.join("templates/page.html"),
            r#"<b class="btn badge js-open">x</b>"#,
        )
        .unwrap();
        std::fs::write(
            d.join("templates/part/row.html"),
            r#"<i class="input">y</i>"#,
        )
        .unwrap();
        std::fs::write(d.join("app.css"), ".btn{}").unwrap();
        let got = undefined_classes(d.join("templates"), d.join("app.css"), &["js-*"]);
        let names: Vec<_> = got.iter().map(|u| u.class.as_str()).collect();
        assert_eq!(names, ["badge", "input"]);
        assert!(got[1].template.ends_with("part/row.html"));
        let missing = std::panic::catch_unwind(|| {
            undefined_classes(d.join("templates"), d.join("nope.css"), &[])
        });
        assert!(missing.is_err(), "an unbuilt stylesheet fails");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
