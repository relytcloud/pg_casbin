# AGENTS.md

This file provides guidance to coding agents when working with code in this repository.

## Coding Guidelines

- Prefer a flat and shallow file layout.
- Keep the extension generic: no application-specific columns or logic.

### Comment and Doc Conventions

- Prefer in-code comments over separate docs. Take advantage of rustdoc.
- Try to keep comments short. In general, comments should be zero or one short line. Code should be mostly self-descriptive, and too many large comments make code harder to read and understand.
- Avoid adding comments specific to how a change was made to the code that relates to a specific issue. For example, a comment like "add +1 to fix an off-by-one error" is not relevant to understanding the code. Such comments belong in a PR description or commit message, not in the code itself.
- Module/file/function/method comments should describe the intuition rather than the implementation.

### Rust Style

- Prefer compile-time `const`/`const fn`, or crates like `phf`.
- Prefer an `enum` over separate const values. Consider meaningful crates like `bitflags`.
- Prefer borrowing over cloning.

#### Functional Style

Prefer functional style. Common patterns:

- `.collect::<[Vec|HashMap|HashSet|...]>` over `Vec::push` etc.
- `try_collect`/`try_fold`/`try_find` over `for e in <iter> { f(e)? }`.
- Prefer `itertools`.
- Consider `gen move { yield <val>; }` in `#![feature(gen_blocks)]`.
- Prefer lazy computation, i.e. `-> impl Iterator<Item = ...>`.

#### SQL Concatenation

This project has a lot of SQL concatenation in code.

- Function, method, and variable names should prefer PG terms, e.g., `_stmt`, `_query`, `_[where|table|subquery]_clause`, `_columns`.
- Must use named arguments in `format!` for readability.
- Avoid round-tripping PG tuples to Rust values. Prefer subqueries, joins, CTEs, etc., to keep them in PG. Also prefer streaming over materialization.
- For each final SQL, apply the "Unnesting arbitrary queries" optimization. See [Neumann, Thomas. "A Formalization of Top-Down Unnesting." arXiv preprint arXiv:2412.04294 (2024).](https://arxiv.org/abs/2412.04294).
