//! `SK-AR-07` library production product-neutrality AST audit.

use std::path::{Path, PathBuf};

use proc_macro2::{Ident, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, Field, ForeignItem, ImplItem, Item, Lit, LitByteStr, LitCStr, LitStr,
    Macro, MetaList, Stmt, TraitItem, Variant,
};

use crate::audit::common::{
    audit_matching_sources, expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs,
    is_doc_attr, is_test_source_path, item_attrs, read_source_file, skip_cfg_test_and_doc,
    stmt_attrs, trait_item_attrs,
};

const FORBIDDEN_PRODUCT_WORDS: &[&str] = &["sport", "bytron", "tproject"];

pub fn verify_product_neutrality(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    audit_matching_sources(
        "SK-AR-07 product-neutrality audit",
        root,
        files,
        |rel| !is_test_source_path(rel),
        audit_product_neutrality_source,
        read_source_file,
    )
}

pub fn audit_product_neutrality_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    let mut visitor = ProductNeutralityVisitor {
        rel,
        violation: None,
    };
    visitor.visit_file(&file);
    match visitor.violation {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

struct ProductNeutralityVisitor<'a> {
    rel: &'a Path,
    violation: Option<String>,
}

impl ProductNeutralityVisitor<'_> {
    fn check_text(&mut self, text: &str) {
        if self.violation.is_some() {
            return;
        }
        for word in split_identifier_words(text) {
            if FORBIDDEN_PRODUCT_WORDS.contains(&word.as_str()) {
                self.violation = Some(format!(
                    "SK-AR-07 violation in `{}`: forbidden product term `{word}`",
                    self.rel.display()
                ));
                return;
            }
        }
    }

    fn scan_token_stream(&mut self, tokens: TokenStream) {
        for tt in tokens {
            if self.violation.is_some() {
                return;
            }
            match tt {
                TokenTree::Group(group) => self.scan_token_stream(group.stream()),
                TokenTree::Ident(ident) => self.check_text(&ident.to_string()),
                TokenTree::Literal(lit) => {
                    if let Ok(parsed) = syn::parse2::<Lit>(TokenTree::Literal(lit).into()) {
                        match parsed {
                            Lit::Str(s) => self.check_text(&s.value()),
                            Lit::ByteStr(b) => {
                                self.check_text(&String::from_utf8_lossy(&b.value()));
                            }
                            Lit::CStr(c) => {
                                self.check_text(&c.value().to_string_lossy());
                            }
                            _ => {}
                        }
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for ProductNeutralityVisitor<'_> {
    skip_cfg_test_and_doc!();

    fn visit_meta_list(&mut self, node: &'ast MetaList) {
        self.visit_path(&node.path);
        self.scan_token_stream(node.tokens.clone());
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.visit_path(&node.path);
        self.scan_token_stream(node.tokens.clone());
    }

    fn visit_ident(&mut self, node: &'ast Ident) {
        self.check_text(&node.to_string());
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.check_text(&node.value());
    }

    fn visit_lit_byte_str(&mut self, node: &'ast LitByteStr) {
        self.check_text(&String::from_utf8_lossy(&node.value()));
    }

    fn visit_lit_cstr(&mut self, node: &'ast LitCStr) {
        self.check_text(&node.value().to_string_lossy());
    }
}

/// Splits text into lowercase word segments respecting `_`, punctuation, digit, and CamelCase
/// boundaries so `Transport`/`ExportFailed`/`TestSupport` remain distinct from `sport`.
pub fn split_identifier_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    for run in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if run.is_empty() {
            continue;
        }
        let chars: Vec<char> = run.chars().collect();
        let mut start = 0;
        for idx in 1..chars.len() {
            let (Some(&prev), Some(&curr)) = (chars.get(idx - 1), chars.get(idx)) else {
                continue;
            };
            let next = chars.get(idx + 1).copied();
            let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_digit() && curr.is_ascii_alphabetic())
                || (prev.is_ascii_alphabetic() && curr.is_ascii_digit())
                || (prev.is_ascii_uppercase()
                    && curr.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()));
            if boundary {
                if let Some(slice) = chars.get(start..idx) {
                    words.push(slice.iter().collect::<String>().to_ascii_lowercase());
                }
                start = idx;
            }
        }
        if let Some(slice) = chars.get(start..) {
            words.push(slice.iter().collect::<String>().to_ascii_lowercase());
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_neutrality_avoids_false_positives_and_catches_prod_leaks() {
        let clean = r#"
            //! Docs mentioning sport, bytron, and tproject are ignored.
            pub enum ClientError {
                Transport(String),
                ExportFailed,
                TestSupport,
            }
            pub fn redact_transport_error() -> &'static str {
                "transport-export-support"
            }
            #[cfg(test)]
            mod tests {
                const URN: &str = "urn:sport:problem:bad";
                struct BytronFixture;
                const PROJ: &str = "tproject";
            }
        "#;
        assert!(
            audit_product_neutrality_source(
                Path::new("crates/infra/http-client/src/lib.rs"),
                clean
            )
            .is_ok()
        );

        for leak in [
            "pub struct SportConfig;",
            r#"const URN: &str = "urn:sport:problem:bad";"#,
            "pub fn bytron_handler() {}",
            r#"const PROJECT: &str = "tproject";"#,
            r#"pub fn msg() -> String { format!("urn:sport:err") }"#,
            r#"#[serde(rename = "bytron_id")] pub struct Payload;"#,
            r#"#[cfg(not(test))] const PROD_TAG: &str = "tproject";"#,
            r#"const BYTES: &[u8] = b"sport_v2";"#,
            r##"const RAW: &str = r#"urn:bytron:v1"#;"##,
            r#"const CSTR: &core::ffi::CStr = c"tproject";"#,
        ] {
            assert!(
                audit_product_neutrality_source(Path::new("crates/kernel/core/src/lib.rs"), leak)
                    .is_err(),
                "expected product leak detection for `{leak}`"
            );
        }
    }
}
