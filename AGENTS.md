# AGENTS.md

This file provides guidance to coding agents when working with code in this repository.

## Coding Guidelines

- Prefer a flat and shallow file layout. Organize the code by features, not by technical buckets, e.g., don't have api.rs, views.rs, data.rs, etc. Instead, do settings.rs, data_panel.rs, code_map.rs, etc.
- Keep the extension generic: no application-specific columns or logic.

### Comment and Doc Conventions

- Prefer in-code comments over separate docs. Take advantage of rustdoc.
- Try to keep comments short. In general, comments should be zero or one short line. Code should be mostly self-descriptive, and too many large comments make code harder to read and understand.
- Avoid adding comments specific to how a change was made to the code that relates to a specific issue. For example, a comment like "add +1 to fix an off-by-one error" is not relevant to understanding the code. Such comments belong in a PR description or commit message, not in the code itself.
- Module/file/function/method comments should describe the intuition rather than the implementation.

### Rust Style

- Use minimal visibility for functions and variables.
- Prefer compile-time `const`/`const fn`, or crates like `phf`.
- Prefer an `enum` over separate const values. Consider meaningful crates like `bitflags`.
- Don't add `#[inline]` unless a benchmark shows a gain. The crate is one `cdylib` built with fat LTO and one codegen unit, so the compiler already inlines across it.

#### Naming

- Use descriptive, intention-revealing names for variables, functions, modules, etc. Don't use generic names like Built, Common, View.
- Use prefixes such as `as_...()`, `to_...()`, or `into_...()` with the appropriate `self` convention: `as_` takes `&self` for a cheap borrowed view, `to_` takes `&self` and builds an owned value, `into_` takes `self` and consumes it.
- Lifetimes should have descriptive names, especially type lifetimes. Exceptions:
  - Type lifetimes that are extremely generic abstractions like `Cow`.
  - It is fine to use anonymous lifetimes (`'_`) where they work.
  - Single-character lifetimes are okay when they are simply expressing the relationship between a method's input and output, or needed for a local higher-ranked lifetime bound (`for<'a>`). Up to two such local lifetimes are fine; if more are needed, use descriptive names.
- Constructors should use `new()`, or `new_with_foo()` if there is more than one. If the constructor returns a `Result`, use `try_new()`. Value-to-value conversions should implement `From`; add a `from_foo()` alias only where the source type alone is ambiguous.
- Don't use abbreviations (especially acronyms and initialisms) that someone outside this project is unlikely to know. Don't abbreviate by deleting letters within a word. Postgres and Casbin terms are exempt, e.g. `stmt`, `cte`, `oid`, `ptype`, `eft`, `dom`.
- Name getters and setters as follows:
  - `foo()` for a getter that returns `&T`, or `T` by value if `T: Copy`.
  - `foo_mut()` for a getter that returns a `&mut T`.
  - `take_foo()` for a getter that "clears" the value (by setting it to None or some other default state) and returns the old value.
  - `set_foo()` for a setter that takes a `T` by value.
  - `replace_foo()` for a setter that returns the old value.
  - `with_foo()` / `with_foo_mut()` for an accessor that operates via a closure. Such an accessor is invoked as `object.with_foo(|foo| frob(foo))`. They can be a good choice in the following situations: (1) When the property is contained in an interior mutability wrapper (e.g. `Mutex` or `RefCell`). (2) When follow-up work or validation is needed after a property is changed and a `set_foo()` accessor cannot be used (for example because the property's type is expensive to clone or cannot be cloned at all).

#### Functional Style

Prefer functional style. Common patterns:

- `.collect::<[Vec|HashMap|HashSet|...]>` over `Vec::push` etc.
- Prefer `itertools`.
- Consider `gen move { yield <val>; }` in `#![feature(gen_blocks)]`.

#### SQL Concatenation

This project has a lot of SQL concatenation in code.

- Function, method, and variable names should prefer PG terms, e.g., `_stmt`, `_query`, `_[where|table|subquery]_clause`, `_columns`.
- Must use named arguments in `format!` for readability.
- Avoid round-tripping PG tuples to Rust values. Prefer subqueries, joins, CTEs, etc., to keep them in PG. Also prefer streaming over materialization.
- For each final SQL, apply the "Unnesting arbitrary queries" optimization. See [Neumann, Thomas. "A Formalization of Top-Down Unnesting." arXiv preprint arXiv:2412.04294 (2024).](https://arxiv.org/abs/2412.04294).

#### Ownership and Borrowing

- Avoid `Rc` and `Arc`. Prefer unique ownership and borrowing over `Rc` and `Arc` for managing memory. Only use `Rc` and `Arc` when the alternative ownership and borrowing structure would be unreasonably complex to write, understand, or maintain.
- Prefer borrows over deep copies. Use `.clone()` when you genuinely need a deep copy of an object. Avoid using `.clone()` as a substitute for borrowing. Design code that works naturally with Rust's ownership and borrowing rules. However, if the borrowing relationships become excessively complex, `.clone()` can be a pragmatic choice. Consider the performance needs of the code while choosing between cloning and borrowing. This advice does not apply to cloning `Rc` or `Arc` pointers. Cloning reference-counted pointers does not create a deep copy, and is an expected way to use them.

#### Function Inputs and Outputs

- Accept flexible references for immutable data. When functions accept borrowed, immutable data, use a reference type that affords the most flexibility. Pass references to the data itself instead of references to smart pointers, containers, or wrappers.

  | Use          | Instead of   |
  | ------------ | ------------ |
  | `&T`         | `&Box<T>`    |
  | `&[T]`       | `&Vec<T>`    |
  | `&str`       | `&String`    |
  | `Option<&T>` | `&Option<T>` |

- Prefer returning iterators (either concrete types or `impl Iterator`) where possible over returning `Vec<T>`. Exceptions:
  - Most callers will need to construct an owned vector.
  - The function's implementation naturally constructs a vector.
  - The returned value will likely need to be randomly indexed.
  - The algorithm works better as a for loop and the forced allocation doesn't matter too much.
  - The function's intended purpose is creating a new owned collection.
  - The function is returning a pre-existing vector.
- Highly reusable library code should accept iterators or `impl IntoIterator` if it only needs to iterate over the input.

#### Traits

- Implement known standard library traits instead of custom methods.
- When implementing a non-prelude `std` trait, qualify it with its module, e.g. `use std::fmt;` then `impl fmt::Display for Foo`, instead of importing the trait itself.
- Prefer accepting generics (`T: Trait` or `impl Trait`) in function parameters over `dyn Trait`.

## Performance and Benchmark

- Reason then measure. Don't start with blind sweeping, or brainless micro/premature optimizations. Always first think about what is the bottleneck by profiling and measurements, reason the cost model. Benchmark is the last step, to verify that your reasoning is correct, if not, correct your model and repeat. Don't use benchmark to guide the optimization.
- Avoid macro benchmark which takes more than 5 minutes to run.
- It's meaningless to repeat a benchmark, if the run to run variance is high, either the machine is not stable -- then wait for it to stabilize, or the benchmark/implementation is broken -- then fix it. Repeating and taking average/median is for losers to cover benchmark flaw.
- Never run full benchmark sweep without explicit approval. Only run a carefully selected subset of relevant benchmarks.
