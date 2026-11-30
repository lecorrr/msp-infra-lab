-- Rows per table of the connected database, as "json|tables|rows". The restore test runs it
-- on the restored copy and msptools restore-check on the source, so both count the same way.
select coalesce(json_object_agg(name, n order by name), '{}'), count(*), coalesce(sum(n), 0)
from (
  select format('%I.%I', table_schema, table_name) as name,
         (xpath('/row/n/text()', query_to_xml(
           format('select count(*) as n from %I.%I', table_schema, table_name),
           false, true, '')))[1]::text::bigint as n
  from information_schema.tables
  where table_type = 'BASE TABLE'
    and table_schema not in ('pg_catalog', 'information_schema')
) as t;
