//! SQL-callable functions. Every `model` argument defaults to the model named 'default'; it is
//! a literal, not a setting, so cached plans compiled against it cannot go stale.

mod enforce;
mod model;
mod rules;
