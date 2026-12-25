//! Exact `syn` + `proc_macro2` AST-based production Rust SLOC counter excluding comments, doc
//! comments (`///`, `//!`, `#[doc = ...]`), blank lines, and `#[cfg(test)]` / `#[cfg(all(test, ...))]`
//! / `#[cfg(any(test))]` subtrees at any AST level.

use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream, TokenTree};
use quote::ToTokens as _;
use syn::punctuated::{Pair, Punctuated};
use syn::visit_mut::{self, VisitMut};
use syn::{
    Arm, Attribute, BareFnArg, Block, ConstParam, Expr, ExprArray, ExprCall, ExprMatch,
    ExprMethodCall, ExprStruct, ExprTuple, Field, FieldPat, FieldValue, FieldsNamed, FieldsUnnamed,
    File, FnArg, ForeignItem, ImplItem, Item, ItemEnum, ItemForeignMod, ItemImpl, ItemMod,
    ItemTrait, LifetimeParam, PatType, Receiver, Signature, Stmt, TraitItem, TypeParam, Variadic,
    Variant,
};

use crate::audit::{
    expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs, is_doc_attr, item_attrs,
    stmt_attrs, trait_item_attrs,
};

/// Counts exact production Rust source lines covered by non-test, non-doc AST tokens.
///
/// Returns `0` if the entire file is gated by a test-only `#[cfg(...)]` attribute or cannot be
/// parsed as valid Rust.
pub fn count_production_rs_sloc(src: &str) -> usize {
    let Ok(mut file) = syn::parse_file(src) else {
        return 0;
    };
    if has_cfg_test(&file.attrs) {
        return 0;
    }

    let mut pruner = StripTestAndDoc;
    pruner.visit_file_mut(&mut file);

    let mut lines = BTreeSet::new();
    collect_token_lines(file.to_token_stream(), &mut lines);
    lines.len()
}

fn strip_doc_attrs(attrs: &mut Vec<Attribute>) {
    attrs.retain(|attr| !is_doc_attr(attr));
}

fn filter_punctuated<T, P>(punct: &mut Punctuated<T, P>, keep: impl Fn(&T) -> bool) {
    let pairs = std::mem::take(punct).into_pairs();
    for pair in pairs {
        if keep(pair.value()) {
            match pair {
                Pair::Punctuated(value, separator) => {
                    punct.push_value(value);
                    punct.push_punct(separator);
                }
                Pair::End(value) => punct.push_value(value),
            }
        }
    }
}

fn fn_arg_attrs(arg: &FnArg) -> &[Attribute] {
    match arg {
        FnArg::Receiver(r) => &r.attrs,
        FnArg::Typed(t) => &t.attrs,
    }
}

fn strip_item_doc_attrs(item: &mut Item) {
    match item {
        Item::Const(i) => strip_doc_attrs(&mut i.attrs),
        Item::Enum(i) => strip_doc_attrs(&mut i.attrs),
        Item::ExternCrate(i) => strip_doc_attrs(&mut i.attrs),
        Item::Fn(i) => strip_doc_attrs(&mut i.attrs),
        Item::ForeignMod(i) => strip_doc_attrs(&mut i.attrs),
        Item::Impl(i) => strip_doc_attrs(&mut i.attrs),
        Item::Macro(i) => strip_doc_attrs(&mut i.attrs),
        Item::Mod(i) => strip_doc_attrs(&mut i.attrs),
        Item::Static(i) => strip_doc_attrs(&mut i.attrs),
        Item::Struct(i) => strip_doc_attrs(&mut i.attrs),
        Item::Trait(i) => strip_doc_attrs(&mut i.attrs),
        Item::TraitAlias(i) => strip_doc_attrs(&mut i.attrs),
        Item::Type(i) => strip_doc_attrs(&mut i.attrs),
        Item::Union(i) => strip_doc_attrs(&mut i.attrs),
        Item::Use(i) => strip_doc_attrs(&mut i.attrs),
        _ => {}
    }
}

fn strip_impl_item_doc_attrs(item: &mut ImplItem) {
    match item {
        ImplItem::Const(i) => strip_doc_attrs(&mut i.attrs),
        ImplItem::Fn(i) => strip_doc_attrs(&mut i.attrs),
        ImplItem::Type(i) => strip_doc_attrs(&mut i.attrs),
        ImplItem::Macro(i) => strip_doc_attrs(&mut i.attrs),
        _ => {}
    }
}

fn strip_trait_item_doc_attrs(item: &mut TraitItem) {
    match item {
        TraitItem::Const(i) => strip_doc_attrs(&mut i.attrs),
        TraitItem::Fn(i) => strip_doc_attrs(&mut i.attrs),
        TraitItem::Type(i) => strip_doc_attrs(&mut i.attrs),
        TraitItem::Macro(i) => strip_doc_attrs(&mut i.attrs),
        _ => {}
    }
}

fn strip_foreign_item_doc_attrs(item: &mut ForeignItem) {
    match item {
        ForeignItem::Fn(i) => strip_doc_attrs(&mut i.attrs),
        ForeignItem::Static(i) => strip_doc_attrs(&mut i.attrs),
        ForeignItem::Type(i) => strip_doc_attrs(&mut i.attrs),
        ForeignItem::Macro(i) => strip_doc_attrs(&mut i.attrs),
        _ => {}
    }
}

fn strip_expr_doc_attrs(expr: &mut Expr) {
    match expr {
        Expr::Array(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Assign(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Async(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Await(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Binary(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Block(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Break(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Call(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Cast(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Closure(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Const(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Continue(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Field(e) => strip_doc_attrs(&mut e.attrs),
        Expr::ForLoop(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Group(e) => strip_doc_attrs(&mut e.attrs),
        Expr::If(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Index(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Infer(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Let(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Lit(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Loop(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Macro(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Match(e) => strip_doc_attrs(&mut e.attrs),
        Expr::MethodCall(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Paren(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Path(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Range(e) => strip_doc_attrs(&mut e.attrs),
        Expr::RawAddr(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Reference(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Repeat(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Return(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Struct(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Try(e) => strip_doc_attrs(&mut e.attrs),
        Expr::TryBlock(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Tuple(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Unary(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Unsafe(e) => strip_doc_attrs(&mut e.attrs),
        Expr::While(e) => strip_doc_attrs(&mut e.attrs),
        Expr::Yield(e) => strip_doc_attrs(&mut e.attrs),
        _ => {}
    }
}

struct StripTestAndDoc;

impl VisitMut for StripTestAndDoc {
    fn visit_file_mut(&mut self, node: &mut File) {
        strip_doc_attrs(&mut node.attrs);
        node.items.retain(|item| !has_cfg_test(item_attrs(item)));
        visit_mut::visit_file_mut(self, node);
    }

    fn visit_item_mut(&mut self, node: &mut Item) {
        strip_item_doc_attrs(node);
        visit_mut::visit_item_mut(self, node);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if let Some((_, items)) = &mut node.content {
            items.retain(|item| !has_cfg_test(item_attrs(item)));
        }
        visit_mut::visit_item_mod_mut(self, node);
    }

    fn visit_item_impl_mut(&mut self, node: &mut ItemImpl) {
        node.items
            .retain(|item| !has_cfg_test(impl_item_attrs(item)));
        visit_mut::visit_item_impl_mut(self, node);
    }

    fn visit_item_trait_mut(&mut self, node: &mut ItemTrait) {
        node.items
            .retain(|item| !has_cfg_test(trait_item_attrs(item)));
        visit_mut::visit_item_trait_mut(self, node);
    }

    fn visit_item_foreign_mod_mut(&mut self, node: &mut ItemForeignMod) {
        node.items
            .retain(|item| !has_cfg_test(foreign_item_attrs(item)));
        visit_mut::visit_item_foreign_mod_mut(self, node);
    }

    fn visit_impl_item_mut(&mut self, node: &mut ImplItem) {
        strip_impl_item_doc_attrs(node);
        visit_mut::visit_impl_item_mut(self, node);
    }

    fn visit_trait_item_mut(&mut self, node: &mut TraitItem) {
        strip_trait_item_doc_attrs(node);
        visit_mut::visit_trait_item_mut(self, node);
    }

    fn visit_foreign_item_mut(&mut self, node: &mut ForeignItem) {
        strip_foreign_item_doc_attrs(node);
        visit_mut::visit_foreign_item_mut(self, node);
    }

    fn visit_block_mut(&mut self, node: &mut Block) {
        node.stmts.retain(|stmt| !has_cfg_test(stmt_attrs(stmt)));
        visit_mut::visit_block_mut(self, node);
    }

    fn visit_stmt_mut(&mut self, node: &mut Stmt) {
        match node {
            Stmt::Local(local) => strip_doc_attrs(&mut local.attrs),
            Stmt::Macro(mac) => strip_doc_attrs(&mut mac.attrs),
            Stmt::Item(_) | Stmt::Expr(_, _) => {}
        }
        visit_mut::visit_stmt_mut(self, node);
    }

    fn visit_fields_named_mut(&mut self, node: &mut FieldsNamed) {
        filter_punctuated(&mut node.named, |field| !has_cfg_test(&field.attrs));
        visit_mut::visit_fields_named_mut(self, node);
    }

    fn visit_fields_unnamed_mut(&mut self, node: &mut FieldsUnnamed) {
        filter_punctuated(&mut node.unnamed, |field| !has_cfg_test(&field.attrs));
        visit_mut::visit_fields_unnamed_mut(self, node);
    }

    fn visit_field_mut(&mut self, node: &mut Field) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_field_mut(self, node);
    }

    fn visit_item_enum_mut(&mut self, node: &mut ItemEnum) {
        filter_punctuated(&mut node.variants, |variant| !has_cfg_test(&variant.attrs));
        visit_mut::visit_item_enum_mut(self, node);
    }

    fn visit_variant_mut(&mut self, node: &mut Variant) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_variant_mut(self, node);
    }

    fn visit_expr_match_mut(&mut self, node: &mut ExprMatch) {
        node.arms.retain(|arm| !has_cfg_test(&arm.attrs));
        visit_mut::visit_expr_match_mut(self, node);
    }

    fn visit_arm_mut(&mut self, node: &mut Arm) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_arm_mut(self, node);
    }

    fn visit_expr_array_mut(&mut self, node: &mut ExprArray) {
        filter_punctuated(&mut node.elems, |expr| !has_cfg_test(expr_attrs(expr)));
        visit_mut::visit_expr_array_mut(self, node);
    }

    fn visit_expr_tuple_mut(&mut self, node: &mut ExprTuple) {
        filter_punctuated(&mut node.elems, |expr| !has_cfg_test(expr_attrs(expr)));
        visit_mut::visit_expr_tuple_mut(self, node);
    }

    fn visit_expr_call_mut(&mut self, node: &mut ExprCall) {
        filter_punctuated(&mut node.args, |expr| !has_cfg_test(expr_attrs(expr)));
        visit_mut::visit_expr_call_mut(self, node);
    }

    fn visit_expr_method_call_mut(&mut self, node: &mut ExprMethodCall) {
        filter_punctuated(&mut node.args, |expr| !has_cfg_test(expr_attrs(expr)));
        visit_mut::visit_expr_method_call_mut(self, node);
    }

    fn visit_expr_struct_mut(&mut self, node: &mut ExprStruct) {
        filter_punctuated(&mut node.fields, |fv| !has_cfg_test(&fv.attrs));
        visit_mut::visit_expr_struct_mut(self, node);
    }

    fn visit_field_value_mut(&mut self, node: &mut FieldValue) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_field_value_mut(self, node);
    }

    fn visit_field_pat_mut(&mut self, node: &mut FieldPat) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_field_pat_mut(self, node);
    }

    fn visit_signature_mut(&mut self, node: &mut Signature) {
        filter_punctuated(&mut node.inputs, |arg| !has_cfg_test(fn_arg_attrs(arg)));
        visit_mut::visit_signature_mut(self, node);
    }

    fn visit_receiver_mut(&mut self, node: &mut Receiver) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_receiver_mut(self, node);
    }

    fn visit_pat_type_mut(&mut self, node: &mut PatType) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_pat_type_mut(self, node);
    }

    fn visit_bare_fn_arg_mut(&mut self, node: &mut BareFnArg) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_bare_fn_arg_mut(self, node);
    }

    fn visit_type_param_mut(&mut self, node: &mut TypeParam) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_type_param_mut(self, node);
    }

    fn visit_lifetime_param_mut(&mut self, node: &mut LifetimeParam) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_lifetime_param_mut(self, node);
    }

    fn visit_const_param_mut(&mut self, node: &mut ConstParam) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_const_param_mut(self, node);
    }

    fn visit_variadic_mut(&mut self, node: &mut Variadic) {
        strip_doc_attrs(&mut node.attrs);
        visit_mut::visit_variadic_mut(self, node);
    }

    fn visit_expr_mut(&mut self, node: &mut Expr) {
        if has_cfg_test(expr_attrs(node)) {
            *node = Expr::Verbatim(TokenStream::new());
            return;
        }
        strip_expr_doc_attrs(node);
        visit_mut::visit_expr_mut(self, node);
    }
}

fn record_span_lines(span: Span, lines: &mut BTreeSet<usize>) {
    let start = span.start().line;
    let end = span.end().line;
    if start > 0 && end >= start {
        lines.extend(start..=end);
    }
}

fn collect_token_lines(stream: TokenStream, lines: &mut BTreeSet<usize>) {
    for tt in stream {
        match tt {
            TokenTree::Group(group) => {
                record_span_lines(group.span_open(), lines);
                record_span_lines(group.span_close(), lines);
                collect_token_lines(group.stream(), lines);
            }
            TokenTree::Ident(ident) => record_span_lines(ident.span(), lines),
            TokenTree::Punct(punct) => record_span_lines(punct.span(), lines),
            TokenTree::Literal(lit) => record_span_lines(lit.span(), lines),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_production_ast_lines_excluding_comments_docs_and_cfg_test_variants() {
        let src = r###"
//! Module doc comment
#![allow(unused)]

/* Nested /* block
   comment */ spanning lines */

/// Doc comment on const
#[doc = "explicit doc attribute"]
pub const SQL: &str = r#"
SELECT 1
FROM orders
"#;

// Line comment
pub enum Mode {
    Prod,
    #[cfg(test)]
    TestOnly,
    #[cfg(all(test, feature = "testing"))]
    TestingCombo,
}

pub struct Config {
    pub limit: usize,
    #[cfg(any(test))]
    pub hook: Option<usize>,
}

pub fn eval(mode: Mode) -> usize {
    #[cfg(test)]
    let _unused = 1;
    #[cfg(all(test, feature = "testing"))]
    {
        let _extra = 2;
    }
    match mode {
        Mode::Prod => 1,
        #[cfg(test)]
        Mode::TestOnly => 2,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ignored() {
        let _ = "not counted";
    }
}

#[cfg(all(test, feature = "testing"))]
fn test_helper() {}
"###;

        // Counted production lines:
        // 1: #![allow(unused)]
        // 2-5: pub const SQL: &str = r#"\nSELECT 1\nFROM orders\n"#; (4 lines)
        // 6: pub enum Mode {
        // 7:     Prod,
        // 8: }
        // 9: pub struct Config {
        // 10:    pub limit: usize,
        // 11: }
        // 12: pub fn eval(mode: Mode) -> usize {
        // 13:    match mode {
        // 14:        Mode::Prod => 1,
        // 15:    }
        // 16: }
        assert_eq!(count_production_rs_sloc(src), 16);
    }

    #[test]
    fn skips_file_gated_with_cfg_test_and_keeps_cfg_not_test() {
        let test_only_file = r#"
#![cfg(all(test, feature = "testing"))]
pub fn helper() -> usize {
    42
}
"#;
        assert_eq!(count_production_rs_sloc(test_only_file), 0);

        let prod_not_test = r#"
#[cfg(not(test))]
pub fn prod_only() -> usize {
    1
}
"#;
        assert_eq!(count_production_rs_sloc(prod_not_test), 4);
    }
}
