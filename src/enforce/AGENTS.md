# enforce module rules

`pgcasbin.enforce(request, model, ...)` is the core SQL interface for pg_casbin extension. This module transforms this function (mainly at planner hook) to reuse mature, well-optimized components in Postgres, and broadly, database field.

## First principles

- **Correctness** is the hard constraint. A rewritten query must return exactly the same result as the per-row function.
- **Performance** is why this extension exists.
- The rewrite should be invisible. A user writes `where pgcasbin.enforce(...)` without hints, new syntax, or tons of tuning settings, and still gets a good plan out of the box.
- Turns the casbin model into a well-normalized relational algebra space, so that planner, optimizer, and executor have a chance. Although Postgres might not be well-optimized for this giant OLAP-style query, we can get wisdom from other analytical engines like DuckDB, Apache DataFusion.
- Optimized for both few allowed rows and many allowed rows. A user who reads 0.1% of a table and one who reads 50% run the same statement, often from the same generic plan. An optimization for one must not make the other ugly.

## Write code that needs little human attention

- Agents write most of this module. Every line of code requires human review, so write readable code not just working code.
- As few concepts as possible. Use common concepts and naming in database field to save human attention.
- Before adding a new optimization, identify similar existing features, and check if it's worth to refactor existing code so it's reusable.
- Build reusable, trustworthy components that have deep logic but thin interface.

## General guides

- Keep the rows in Postgres. Round-trip to Rust values in data paths is always a performance issue.
- Research frontier optimizations from OLAP database field. Postgres might be too outdated to contain these optimizations, so you should implement them by yourself. Example: "Unnesting arbitrary queries" from [Neumann, Thomas. "A Formalization of Top-Down Unnesting." arXiv preprint arXiv:2412.04294 (2024).](https://arxiv.org/abs/2412.04294). However, consider a minimal approach to include these optimizations. Do not build a full optimizer when you can "manually" rewrite the queries.
  - Implement [Neumann, T. (2025). Improving Unnesting of Complex Queries.](https://15799.courses.cs.cmu.edu/spring2025/papers/11-unnesting/neumann-btw2025.pdf). Inspect the generated queries in the regression tests. Never output a correlated subquery or a dependent join. Use a materialized CTE only if it is not correlated and makes the query either fast or simple.
- Give the planner accurate row and cost estimates should help it picks a good plan at any table size.
