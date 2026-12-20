//! Static contract-strength & spec-compliance grader for Rattle/AnTT crates.
//!
//! Distinguishes true value-level mathematical spec compliance (`FullSpec`)
//! from shape/length/empty-guard-only contracts (`BoundsOnly`), vacuous
//! contracts (`Vacuous`), and unannotated functions (`None`).
//!
//! Shared semantics with `maraca-registry/server` so local `maraca shake` /
//! `maraca audit` grades match `maraca.dev` 1-for-1.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Per-function contract strength grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractStrength {
    /// No `requires` / `ensures` contract (memory safety / totality only).
    None,
    /// Contains a vacuous `ensures` clause (`⊤`, `true`, `True`, `()`, `... → ⊤`).
    Vacuous,
    /// Has non-vacuous contracts, but only proves shapes, lengths, numeric
    /// ranges, empty-input guards, or one-sided `elim ... | Err _ ↦ ⊤`.
    BoundsOnly,
    /// Value-level behavioral specification: binds `result` / `self.new` via
    /// exact equality, biconditional, or two-sided `elim` against substantive
    /// expressions or computational `specs/*.antt` definitions.
    FullSpec,
}

impl ContractStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            ContractStrength::None => "none",
            ContractStrength::Vacuous => "vacuous",
            ContractStrength::BoundsOnly => "bounds_only",
            ContractStrength::FullSpec => "full_spec",
        }
    }
}

/// Strength report for one `pub fn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnContractReport {
    pub file: String,
    pub name: String,
    pub strength: ContractStrength,
    pub reason: String,
    pub ensures_count: usize,
    pub requires_count: usize,
}

/// Aggregate contract-strength report for a crate.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrateSpecReport {
    pub pub_fn_count: usize,
    pub full_spec_count: usize,
    pub bounds_only_count: usize,
    pub vacuous_count: usize,
    pub unannotated_count: usize,
    pub proof_tier: String,
    pub proof_tier_label: String,
    pub functions: Vec<FnContractReport>,
}

impl CrateSpecReport {
    pub fn is_fully_spec_verified(&self) -> bool {
        self.pub_fn_count == 0 || self.full_spec_count == self.pub_fn_count
    }
}

/// Analyze `specs/*.antt` files and return the set of spec identifiers whose
/// definitions are pure shape/length/range predicates (e.g. `Digest32 n = n ≡ 32`,
/// `ProgBound n = (1 ≤ n) × (n ≤ 1024)`), rather than value-level computations.
pub fn collect_shape_only_specs(spec_texts: &[String]) -> BTreeSet<String> {
    let mut defs: BTreeMap<String, String> = BTreeMap::new();
    for text in spec_texts {
        parse_antt_spec_defs(text, &mut defs);
    }

    let mut shape_only: BTreeSet<String> = BTreeSet::new();
    for (name, body) in &defs {
        if is_shape_only_spec_body(body) {
            shape_only.insert(name.clone());
        }
    }
    shape_only
}

fn parse_antt_spec_defs(text: &str, out: &mut BTreeMap<String, String>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let after_kw = trimmed
            .strip_prefix("abbrev pub ")
            .or_else(|| trimmed.strip_prefix("unfoldable pub "))
            .or_else(|| trimmed.strip_prefix("pub "));
        if let Some(rest) = after_kw {
            if let Some(name) = rest.split(|c: char| c.is_whitespace() || c == ':').next() {
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    && rest.contains(':')
                {
                    // Collect subsequent equation lines for `name` until blank line or next declaration.
                    let mut body = String::new();
                    let mut j = i + 1;
                    while j < lines.len() {
                        let l = lines[j];
                        let lt = l.trim();
                        if lt.is_empty()
                            || lt.starts_with("--")
                            || lt.starts_with("abbrev ")
                            || lt.starts_with("unfoldable ")
                            || lt.starts_with("pub ")
                            || lt.starts_with("from ")
                            || lt.starts_with("mod ")
                        {
                            break;
                        }
                        if !body.is_empty() {
                            body.push(' ');
                        }
                        if let Some((_, rhs)) = lt.split_once('=') {
                            body.push_str(rhs.trim());
                        } else {
                            body.push_str(lt);
                        }
                        j += 1;
                    }
                    if !body.is_empty() {
                        out.insert(name.to_string(), body);
                    }
                }
            }
        }
        i += 1;
    }
}

fn is_shape_only_spec_body(body: &str) -> bool {
    let b = body.trim();
    if b.is_empty() {
        return true;
    }
    // Computational / value-level operators indicate a real mathematical spec.
    let value_ops = [
        "cond ",
        "elim ",
        "get_elem?",
        "get_or",
        "bit_xor",
        "bit_and",
        "bit_or",
        "rotate_right",
        "rotate_left",
        "∷",
        "++",
        " + ",
        " - ",
        " * ",
        " / ",
        " % ",
        "eqb ",
        "ltb ",
        "leb ",
        "some ",
        "none",
        "Some ",
        "None",
        "true",
        "false",
    ];
    if value_ops.iter().any(|op| b.contains(op)) {
        return false;
    }
    // If body is strictly simple comparisons/conjunctions over lengths/bounds
    // (e.g. `n ≡ 32`, `(1 ≤ n) × (n ≤ 1024)`, `(s ≤ e) × (e ≤ tlen)`), it's shape-only.
    true
}

/// Extract balanced `{ ... }` blocks following `keyword` (`ensures` or `requires`).
pub fn extract_contract_clauses(decl: &str, keyword: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = decl.as_bytes();
    let kw = keyword.as_bytes();
    let mut i = 0;
    while i + kw.len() <= bytes.len() {
        if &bytes[i..i + kw.len()] == kw {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let mut j = i + kw.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if prev_ok && j < bytes.len() && bytes[j] == b'{' {
                let start = j + 1;
                let mut depth = 1usize;
                j += 1;
                while j < bytes.len() && depth > 0 {
                    if bytes[j] == b'{' {
                        depth += 1;
                    } else if bytes[j] == b'}' {
                        depth -= 1;
                    }
                    j += 1;
                }
                if depth == 0 {
                    let body = decl[start..j - 1].trim().to_string();
                    out.push(body);
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Check if a single `ensures` clause body is trivially vacuous (`⊤`, `true`, `... → ⊤`).
pub fn is_vacuous_clause(clause: &str) -> bool {
    let t = clause.trim();
    if t.is_empty() || matches!(t, "⊤" | "true" | "True" | "()" | "Top") {
        return true;
    }
    // Check `P → ⊤` or `P -> ⊤`
    for arrow in ["→", "->"] {
        if let Some((_, rhs)) = t.rsplit_once(arrow) {
            let r = rhs.trim().trim_end_matches(')').trim();
            if matches!(r, "⊤" | "true" | "True" | "()") {
                return true;
            }
        }
    }
    false
}

/// Grade a single `pub fn` declaration (including its `requires`/`ensures` clauses).
pub fn grade_pub_fn_decl(
    file: &str,
    fn_name: &str,
    decl: &str,
    shape_only_specs: &BTreeSet<String>,
) -> FnContractReport {
    let ensures = extract_contract_clauses(decl, "ensures");
    let requires = extract_contract_clauses(decl, "requires");

    if ensures.is_empty() {
        if requires.is_empty() {
            return FnContractReport {
                file: file.to_string(),
                name: fn_name.to_string(),
                strength: ContractStrength::None,
                reason: "no functional contract (memory safety / totality only)".to_string(),
                ensures_count: 0,
                requires_count: 0,
            };
        }
        return FnContractReport {
            file: file.to_string(),
            name: fn_name.to_string(),
            strength: ContractStrength::BoundsOnly,
            reason: "precondition only (no ensures postcondition)".to_string(),
            ensures_count: 0,
            requires_count: requires.len(),
        };
    }

    for c in &ensures {
        if is_vacuous_clause(c) {
            return FnContractReport {
                file: file.to_string(),
                name: fn_name.to_string(),
                strength: ContractStrength::Vacuous,
                reason: "vacuous ensures clause (`⊤` / `true`)".to_string(),
                ensures_count: ensures.len(),
                requires_count: requires.len(),
            };
        }
    }

    // Special case: genuine getter functions (`len`, `capacity`, `count`, `prog_len`,
    // `available`, `is_empty`) where `result ≡ length self.now.<field>` or `result ≡ self.now.<field>`
    // IS the complete functional spec of the getter!
    let is_length_getter = matches!(
        fn_name,
        "len" | "length" | "capacity" | "cap" | "count" | "size" | "prog_len" | "is_empty"
    ) || fn_name.ends_with("_len")
        || fn_name.ends_with("_count")
        || fn_name.ends_with("_size");

    let is_empty_init_or_clear = matches!(
        fn_name,
        "new" | "with_capacity" | "clear" | "reset" | "default"
    );

    let mut has_full_spec = false;
    let mut has_true_branch = false;
    let mut has_false_branch = false;
    let mut has_self_value_eq = false;
    let mut weak_reasons: Vec<String> = Vec::new();

    for c in &ensures {
        let norm = normalize_ws(c);

        // Track two-sided boolean biconditionals spread across separate ensures clauses
        // (e.g., `result ≡ true → P` + `result ≡ false → Q`, or `P → result ≡ true` + `result ≡ true → Q`).
        if norm.contains("result ≡ true") || norm.contains("result == true") {
            if norm.contains("→") || norm.contains("->") {
                has_true_branch = true;
            }
        }
        if norm.contains("result ≡ false") || norm.contains("result == false") {
            if norm.contains("→") || norm.contains("->") {
                has_false_branch = true;
            }
        }

        match classify_single_clause(&norm, is_length_getter, is_empty_init_or_clear, shape_only_specs) {
            ClauseGrade::FullSpec => {
                has_full_spec = true;
            }
            ClauseGrade::SelfFieldExact => {
                has_self_value_eq = true;
            }
            ClauseGrade::Weak(reason) => {
                if !weak_reasons.contains(&reason) {
                    weak_reasons.push(reason);
                }
            }
        }
    }

    // Two-sided boolean biconditional across clauses (e.g. `is_empty`, `ct_eq_32`, `classify`).
    if has_true_branch && has_false_branch {
        // Ensure it's not purely `length x ≡ 0 → result ≡ true` AND `1 ≤ length x → result ≡ false`
        // unless it's an `is_empty`-style function, where that IS the exact spec!
        if is_length_getter || ensures.iter().any(|c| !is_empty_guard_only(&normalize_ws(c))) {
            has_full_spec = true;
        }
    }

    // Check `a ≡ b → result ≡ true` paired with `result ≡ true → BytesEq32 a b` (biconditional equality).
    if ensures.len() >= 2 {
        let forward_eq = ensures
            .iter()
            .any(|c| {
                let n = normalize_ws(c);
                n.contains("→ result ≡ true") && !is_empty_guard_only(&n)
            });
        let reverse_eq = ensures
            .iter()
            .any(|c| {
                let n = normalize_ws(c);
                (n.starts_with("result ≡ true →") || n.starts_with("(result ≡ true) →"))
                    && !is_length_only_expr(n.split('→').nth(1).unwrap_or(""), shape_only_specs)
            });
        if forward_eq && reverse_eq {
            has_full_spec = true;
        }
    }

    if has_self_value_eq {
        has_full_spec = true;
    }

    if has_full_spec {
        FnContractReport {
            file: file.to_string(),
            name: fn_name.to_string(),
            strength: ContractStrength::FullSpec,
            reason: "value-level behavioral spec verified in AnTT".to_string(),
            ensures_count: ensures.len(),
            requires_count: requires.len(),
        }
    } else {
        let reason = if weak_reasons.is_empty() {
            "bounds/shape-only contract (does not specify full input-output value relation)"
                .to_string()
        } else {
            weak_reasons.join("; ")
        };
        FnContractReport {
            file: file.to_string(),
            name: fn_name.to_string(),
            strength: ContractStrength::BoundsOnly,
            reason,
            ensures_count: ensures.len(),
            requires_count: requires.len(),
        }
    }
}

enum ClauseGrade {
    FullSpec,
    SelfFieldExact,
    Weak(String),
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn classify_single_clause(
    clause: &str,
    is_length_getter: bool,
    is_empty_init_or_clear: bool,
    shape_only_specs: &BTreeSet<String>,
) -> ClauseGrade {
    // 1. Check top-level propositional `elim ... [ ... ]` clauses.
    // Value-level equalities like `result ≡ elim level [ | Permissive ↦ true | ... ]`
    // return a Bool/value (not vacuous `⊤`) and fall through to equality grading below.
    if clause.trim_start().starts_with("elim ") && clause.contains('[') {
        // One-sided `| Err _ ↦ ⊤` or `| None ↦ ⊤` is an escape hatch that lets a
        // broken implementation trivially return Err/None for every input!
        if has_top_elim_arm(clause) {
            return ClauseGrade::Weak(
                "one-sided elim (`↦ ⊤` arm allows trivial Err/None return)".to_string(),
            );
        }
        // Two-sided `elim` with zero `↦ ⊤` arms: check it's not purely length-only.
        if is_length_only_expr(clause, shape_only_specs) {
            return ClauseGrade::Weak("length/shape-only elim contract".to_string());
        }
        return ClauseGrade::FullSpec;
    }

    // 2. Check implications `LHS → RHS`.
    if let Some((lhs, rhs)) = split_top_level_arrow(clause) {
        if is_empty_guard_only(clause) && !is_length_getter {
            return ClauseGrade::Weak(
                "empty/boundary-input guard only (unconstrained on general inputs)".to_string(),
            );
        }
        // Check biconditional conjunction `(result ≡ true → ...) × (result ≡ false → ...)`.
        if clause.contains('×')
            && (clause.contains("result ≡ true") && clause.contains("result ≡ false"))
        {
            return ClauseGrade::FullSpec;
        }
        // Check `1 ≤ self.old.cap → IsMru ...` or `self.now.total_count ≢ 0 → result ≡ Some self.now.min_val`.
        if (lhs.contains("≢ 0") || lhs.contains("1 ≤") || lhs.contains("0 <"))
            && !is_length_only_expr(rhs, shape_only_specs)
            && !is_range_only_expr(rhs)
            && !rhs.contains("≢ None")
        {
            return ClauseGrade::FullSpec;
        }
        // One-way implication `result ≡ true → ...` without converse is partial unless paired.
        if lhs.trim().starts_with("result ≡") {
            return ClauseGrade::Weak(
                "one-way implication (missing converse specifying when result must hold)"
                    .to_string(),
            );
        }
        if is_length_only_expr(rhs, shape_only_specs) || is_range_only_expr(rhs) {
            return ClauseGrade::Weak("bounds/length-only postcondition".to_string());
        }
        return ClauseGrade::Weak(
            "conditional implication only (unconstrained when guard is false)".to_string(),
        );
    }

    // 3. Unconditional clauses!
    // Check if the entire clause is purely `length ...` or a shape-only spec predicate.
    if is_length_only_expr(clause, shape_only_specs) {
        if is_length_getter && (clause.starts_with("result ≡ length ") || clause.contains("result ≡ eqb (length ")) {
            return ClauseGrade::FullSpec;
        }
        if is_empty_init_or_clear
            && (clause.ends_with(" ≡ 0") || clause.contains("≡ 0"))
            && (clause.contains("length self.new.") || clause.contains("length result."))
        {
            return ClauseGrade::FullSpec;
        }
        return ClauseGrade::Weak("length/shape-only contract".to_string());
    }

    // Check pure range/monotonicity inequalities (`result < 256`, `self.old.x ≤ self.new.x`).
    if is_range_only_expr(clause) {
        return ClauseGrade::Weak("range/monotonicity bound only".to_string());
    }

    // Exact value equation on `result` or `result.<field>`!
    if clause.starts_with("result ≡ ")
        || clause.starts_with("result.") && clause.contains(" ≡ ")
        || clause.contains(" ≡ result")
    {
        return ClauseGrade::FullSpec;
    }

    // Exact value equation on mutated `self.new.<field> ≡ <expr>` (excluding mere `self.new.cap ≡ self.old.cap` preservation alone? Wait: `self.new.field ≡ <computed>` or `self.new.total_count ≡ 0` for reset!).
    if clause.contains("self.new.") && clause.contains(" ≡ ") {
        // Merely preserving an immutable config field (`self.new.cap ≡ self.old.cap`) alone is not full spec
        // unless it's computing a value or resetting state.
        let is_trivial_preserve = is_trivial_field_preservation(clause);
        if !is_trivial_preserve {
            return ClauseGrade::SelfFieldExact;
        }
        return ClauseGrade::Weak("field-preservation invariant only".to_string());
    }

    // Unconditional call to a substantive non-shape spec predicate (e.g. `key_absent self.new.keys key ≡ true`, `is_sorted_asc result ≡ true`, `IsMru ...`).
    if clause.contains(" ≡ ") {
        return ClauseGrade::FullSpec;
    }

    ClauseGrade::Weak("bounds/shape-only contract".to_string())
}

fn has_top_elim_arm(clause: &str) -> bool {
    for arm in clause.split('|').skip(1) {
        if let Some((_, rhs)) = arm.split_once('↦').or_else(|| arm.split_once("=>")) {
            let r = rhs.trim().trim_end_matches(']').trim();
            if matches!(r, "⊤" | "true" | "True" | "()") {
                return true;
            }
        }
    }
    false
}

fn split_top_level_arrow(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    for (idx, &(byte_i, ch)) in chars.iter().enumerate() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '→' if depth == 0 => {
                let next_byte = chars.get(idx + 1).map(|x| x.0).unwrap_or(s.len());
                return Some((&s[..byte_i], &s[next_byte..]));
            }
            '-' if depth == 0 => {
                if let Some(&(_, '>')) = chars.get(idx + 1) {
                    let next_byte = chars.get(idx + 2).map(|x| x.0).unwrap_or(s.len());
                    return Some((&s[..byte_i], &s[next_byte..]));
                }
            }
            _ => {}
        }
    }
    None
}

fn is_empty_guard_only(clause: &str) -> bool {
    let Some((lhs, _)) = split_top_level_arrow(clause) else {
        return false;
    };
    let l = lhs.trim();
    l.contains("≡ 0")
        || l.contains("== 0")
        || l.contains("< 1")
        || l.contains("< 2")
        || l.contains("≤ 1")
        || (l.contains("length ") && (l.contains("< ") || l.contains("> ") || l.contains("≤ ")))
}

fn is_trivial_field_preservation(clause: &str) -> bool {
    // Matches `self.new.foo ≡ self.old.foo`
    let parts: Vec<&str> = clause.split(" ≡ ").collect();
    if parts.len() == 2 {
        let l = parts[0].trim();
        let r = parts[1].trim();
        if let (Some(lf), Some(rf)) = (l.strip_prefix("self.new."), r.strip_prefix("self.old.")) {
            return lf == rf;
        }
    }
    false
}

fn is_range_only_expr(expr: &str) -> bool {
    let e = expr.trim();
    if e.contains(" ≡ ") || e.contains(" == ") {
        return false;
    }
    e.contains(" ≤ ") || e.contains(" < ") || e.contains(" ≥ ") || e.contains(" > ")
        || e.contains(" <= ") || e.contains(" >= ")
}

fn is_length_only_expr(expr: &str, shape_only_specs: &BTreeSet<String>) -> bool {
    let e = expr.trim();
    // Check if the clause is just calling a shape-only spec like `Digest32 (length result)` or `ProgBound (length re.prog)`.
    if let Some(head) = e.split_whitespace().next() {
        let clean_head = head.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        if shape_only_specs.contains(clean_head) && !e.contains(" × ") {
            return true;
        }
    }
    if !e.contains("length ") {
        return false;
    }
    // Strip all `length <ident.path>` occurrences; if `result` or `self.new` no longer
    // appears anywhere outside `length ...`, then the clause ONLY constrains lengths!
    let mut stripped = e.to_string();
    while let Some(pos) = stripped.find("length ") {
        let rest = &stripped[pos + "length ".len()..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '}' | ','))
            .unwrap_or(rest.len());
        stripped.replace_range(pos..pos + "length ".len() + end, "__LEN__");
    }
    !stripped.contains("result") && !stripped.contains("self.new")
}

/// Extract all `pub fn` declarations (with their attributes and `requires`/`ensures`
/// clauses up to the opening `{` of the function body) from a Rattle source file.
pub fn extract_pub_fn_decls(src: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("//") {
            i += 1;
            continue;
        }
        let fn_start = trimmed
            .strip_prefix("pub fn ")
            .or_else(|| trimmed.strip_prefix("pub async fn "))
            .or_else(|| trimmed.strip_prefix("pub const fn "))
            .or_else(|| trimmed.strip_prefix("pub unsafe fn "));
        if let Some(after) = fn_start {
            let name = after
                .split(|c: char| c == '(' || c == '<' || c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_string();
            // Gather preceding attributes (`#[total]`, etc.).
            let mut decl_lines: Vec<String> = Vec::new();
            let mut back = i;
            while back > 0 {
                let prev = lines[back - 1].trim();
                if prev.starts_with("#[") {
                    decl_lines.push(prev.to_string());
                    back -= 1;
                } else {
                    break;
                }
            }
            decl_lines.reverse();
            // Skip `#[test]` functions — tests are not part of the crate's public API.
            if decl_lines.iter().any(|a| a.starts_with("#[test")) {
                i += 1;
                continue;
            }

            // Gather signature + requires/ensures up to the function body's opening `{`.
            // Note: `requires { ... }` and `ensures { ... }` contain `{ ... }` blocks,
            // so we skip balanced contract braces and stop at the standalone body `{`.
            let mut sig = String::new();
            let mut j = i;
            let mut in_contract_brace = 0usize;
            let mut expecting_contract_brace = false;
            let mut found_body = false;

            while j < lines.len() && !found_body {
                let line = lines[j];
                let code_part = line.split("//").next().unwrap_or("");
                for (k, ch) in code_part.char_indices() {
                    if in_contract_brace == 0 {
                        let rem = &code_part[k..];
                        if rem.starts_with("requires")
                            && rem
                                .as_bytes()
                                .get(8)
                                .map(|b| b.is_ascii_whitespace() || *b == b'{')
                                .unwrap_or(true)
                        {
                            expecting_contract_brace = true;
                        } else if rem.starts_with("ensures")
                            && rem
                                .as_bytes()
                                .get(7)
                                .map(|b| b.is_ascii_whitespace() || *b == b'{')
                                .unwrap_or(true)
                        {
                            expecting_contract_brace = true;
                        }
                    }
                    if ch == '{' {
                        if expecting_contract_brace || in_contract_brace > 0 {
                            in_contract_brace += 1;
                            expecting_contract_brace = false;
                            sig.push('{');
                        } else {
                            found_body = true;
                            break;
                        }
                    } else if ch == '}' && in_contract_brace > 0 {
                        in_contract_brace -= 1;
                        sig.push('}');
                    } else {
                        sig.push(ch);
                    }
                }
                sig.push('\n');
                j += 1;
                if j > i + 80 {
                    break;
                }
            }
            if !decl_lines.is_empty() {
                sig = format!("{}\n{}", decl_lines.join("\n"), sig);
            }
            if !name.is_empty() {
                out.push((name, sig.trim().to_string()));
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

/// Analyze a whole crate directory (`src/**/*.{rt,rs}` + `specs/**/*.antt`).
pub fn analyze_crate_spec_strength(root: &Path) -> CrateSpecReport {
    let mut spec_texts = Vec::new();
    if root.join("specs").is_dir() {
        for entry in walkdir::WalkDir::new(root.join("specs")).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("antt") {
                if let Ok(t) = fs::read_to_string(p) {
                    spec_texts.push(t);
                }
            }
        }
    }
    let shape_only = collect_shape_only_specs(&spec_texts);

    let mut report = CrateSpecReport::default();
    if root.join("src").is_dir() {
        let mut src_files: Vec<std::path::PathBuf> = walkdir::WalkDir::new(root.join("src"))
            .into_iter()
            .flatten()
            .map(|e| e.into_path())
            .filter(|p| {
                p.is_file()
                    && matches!(p.extension().and_then(|e| e.to_str()), Some("rt" | "rs"))
            })
            .collect();
        src_files.sort();
        for p in src_files {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .to_string();
            let Ok(text) = fs::read_to_string(&p) else {
                continue;
            };
            for (fn_name, decl) in extract_pub_fn_decls(&text) {
                let fn_rep = grade_pub_fn_decl(&rel, &fn_name, &decl, &shape_only);
                report.pub_fn_count += 1;
                match fn_rep.strength {
                    ContractStrength::FullSpec => report.full_spec_count += 1,
                    ContractStrength::BoundsOnly => report.bounds_only_count += 1,
                    ContractStrength::Vacuous => report.vacuous_count += 1,
                    ContractStrength::None => report.unannotated_count += 1,
                }
                report.functions.push(fn_rep);
            }
        }
    }

    let (tier, label) = if report.pub_fn_count > 0
        && report.full_spec_count == report.pub_fn_count
        && report.vacuous_count == 0
    {
        ("full_spec", "Fully Spec-Verified")
    } else if report.pub_fn_count > 0
        && (report.full_spec_count + report.bounds_only_count) == report.pub_fn_count
        && report.vacuous_count == 0
    {
        ("partial_spec", "Partial (Bounds & Shape Contracts)")
    } else if report.full_spec_count > 0 || report.bounds_only_count > 0 {
        ("partial_functional", "Partial Functional Proofs")
    } else {
        ("safety_only", "Memory-Safe Only")
    };
    report.proof_tier = tier.to_string();
    report.proof_tier_label = label.to_string();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_full_spec_from_bounds_only_and_vacuous() {
        let specs = vec![
            r#"
abbrev pub Digest32 : ℕ → Type 0
Digest32 n = n ≡ 32

unfoldable pub blake3_compress_spec : List ℕ → List ℕ → ℕ → ℕ → ℕ → List ℕ
blake3_compress_spec cv m c l f = bit_xor (get_or cv 0 0) l ∷ []
"#
            .to_string(),
        ];
        let shape = collect_shape_only_specs(&specs);
        assert!(shape.contains("Digest32"));
        assert!(!shape.contains("blake3_compress_spec"));

        // 1. Real mathematical spec compliance -> FullSpec
        let r_compress = grade_pub_fn_decl(
            "src/lib.rt",
            "compress",
            "#[total]\npub fn compress(cv: &[u32; 8]) -> [u32; 16]\n  ensures { result ≡ blake3_compress_spec cv.now }",
            &shape,
        );
        assert_eq!(r_compress.strength, ContractStrength::FullSpec);

        // 2. Length-only alias -> BoundsOnly
        let r_hash = grade_pub_fn_decl(
            "src/lib.rt",
            "hash",
            "#[total]\npub fn hash(input: &[u8]) -> [u8; 32]\n  ensures { Digest32 (length result) }",
            &shape,
        );
        assert_eq!(r_hash.strength, ContractStrength::BoundsOnly);

        // 3. Empty-input guard only -> BoundsOnly
        let r_match = grade_pub_fn_decl(
            "src/lib.rt",
            "is_match",
            "#[total]\npub fn is_match(re: &Regex, text: &[u8]) -> bool\n  ensures { length re.now.prog ≡ 0 → result ≡ false }",
            &shape,
        );
        assert_eq!(r_match.strength, ContractStrength::BoundsOnly);

        // 4. One-sided elim `| Err _ ↦ ⊤` -> BoundsOnly
        let r_parse = grade_pub_fn_decl(
            "src/lib.rt",
            "compile",
            "#[total]\npub fn compile(p: &[u8]) -> Result<Regex, E>\n  ensures { elim result [ | Ok re ↦ 1 ≤ length re.prog | Err _ ↦ ⊤ ] }",
            &shape,
        );
        assert_eq!(r_parse.strength, ContractStrength::BoundsOnly);

        // 5. Two-sided elim (no ⊤!) -> FullSpec
        let r_gcra = grade_pub_fn_decl(
            "src/lib.rt",
            "check",
            "#[total]\npub fn check(&mut self, now: u64) -> Result<u64, u64>\n  ensures { elim result [ | Ok rem ↦ self.new.tat ≡ gcra_next_tat now | Err r ↦ self.new.tat ≡ self.old.tat ] }",
            &shape,
        );
        assert_eq!(r_gcra.strength, ContractStrength::FullSpec);

        // 6. Vacuous -> Vacuous
        let r_vac = grade_pub_fn_decl(
            "src/lib.rt",
            "bad",
            "#[total]\npub fn bad(x: u64) -> u64\n  ensures { ⊤ }",
            &shape,
        );
        assert_eq!(r_vac.strength, ContractStrength::Vacuous);

        // 7. Value-level `result ≡ elim ... [ | Permissive ↦ true | ... ]` -> FullSpec (Bool value, not vacuous ⊤!)
        let r_val_elim = grade_pub_fn_decl(
            "src/lib.rt",
            "evaluate_dep_trust",
            "#[total]\npub fn evaluate_dep_trust(level: TrustLevel) -> bool\n  ensures { result ≡ elim level [ | TrustLevel.Strict ↦ strict_b | TrustLevel.Permissive ↦ true ] }",
            &shape,
        );
        assert_eq!(r_val_elim.strength, ContractStrength::FullSpec);
    }
}
