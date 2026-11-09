-- Guides by name, with the heading after each one's front matter.
select name, brief, split_part(split_part(pgcasbin.guide(name), E'\n---\n\n', 2), E'\n', 1) as heading
from pgcasbin.guides();
select pgcasbin.guide() = pgcasbin.guide('usage') as default_is_usage;
select pgcasbin.guide('replication');
select pgcasbin.guide(null) is null as null_guide;

-- Deprecated.
select pgcasbin.usage_guide() = pgcasbin.guide() as usage_guide_is_usage;
