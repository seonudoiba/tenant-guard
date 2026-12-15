//! Built-in MySQL / MariaDB functions a tenant session may call.
//!
//! Stored functions can read any table, so they would bypass the rewriter. Any
//! function not on this list (or qualified with a schema) is refused. `LOAD_FILE`
//! is left out on purpose.

pub const BUILTINS: &[&str] = &[
    // control flow and comparison
    "if", "ifnull", "nullif", "coalesce", "greatest", "least", "interval", "isnull", "strcmp",
    // aggregates
    "avg", "bit_and", "bit_or", "bit_xor", "count", "group_concat", "json_arrayagg",
    "json_objectagg", "max", "min", "std", "stddev", "stddev_pop", "stddev_samp", "sum",
    "var_pop", "var_samp", "variance", "any_value",
    // window
    "cume_dist", "dense_rank", "first_value", "lag", "last_value", "lead", "nth_value", "ntile",
    "percent_rank", "rank", "row_number",
    // string
    "ascii", "bin", "bit_length", "char", "char_length", "character_length", "concat",
    "concat_ws", "elt", "export_set", "field", "find_in_set", "format", "from_base64", "hex",
    "insert", "instr", "lcase", "left", "length", "locate", "lower", "lpad", "ltrim", "make_set",
    "mid", "oct", "octet_length", "ord", "position", "quote", "regexp_instr", "regexp_like",
    "regexp_replace", "regexp_substr", "repeat", "replace", "reverse", "right", "rpad", "rtrim",
    "soundex", "space", "substr", "substring", "substring_index", "to_base64", "trim", "ucase",
    "unhex", "upper", "weight_string", "collation", "charset", "coercibility", "convert", "cast",
    "char_length", "lengthb", "natural_sort_key", "sformat",
    // numeric
    "abs", "acos", "asin", "atan", "atan2", "ceil", "ceiling", "conv", "cos", "cot", "crc32",
    "degrees", "div", "exp", "floor", "ln", "log", "log10", "log2", "mod", "pi", "pow", "power",
    "radians", "rand", "round", "sign", "sin", "sqrt", "tan", "truncate",
    // date and time
    "adddate", "addtime", "convert_tz", "curdate", "current_date", "current_time",
    "current_timestamp", "curtime", "date", "date_add", "date_format", "date_sub", "datediff",
    "day", "dayname", "dayofmonth", "dayofweek", "dayofyear", "extract", "from_days",
    "from_unixtime", "get_format", "hour", "last_day", "localtime", "localtimestamp", "makedate",
    "maketime", "microsecond", "minute", "month", "monthname", "now", "period_add",
    "period_diff", "quarter", "sec_to_time", "second", "str_to_date", "subdate", "subtime",
    "sysdate", "time", "time_format", "time_to_sec", "timediff", "timestamp", "timestampadd",
    "timestampdiff", "to_days", "to_seconds", "unix_timestamp", "utc_date", "utc_time",
    "utc_timestamp", "week", "weekday", "weekofyear", "year", "yearweek",
    // JSON
    "json_array", "json_array_append", "json_array_insert", "json_contains",
    "json_contains_path", "json_depth", "json_extract", "json_insert", "json_keys",
    "json_length", "json_merge", "json_merge_patch", "json_merge_preserve", "json_object",
    "json_overlaps", "json_pretty", "json_quote", "json_remove", "json_replace",
    "json_schema_valid", "json_schema_validation_report", "json_search", "json_set",
    "json_storage_free", "json_storage_size", "json_type", "json_unquote", "json_valid",
    "json_value", "member of", "json_query", "json_exists", "json_detailed", "json_compact",
    "json_loose", "json_normalize", "json_equals",
    // encryption and hashing (no file or server access)
    "aes_decrypt", "aes_encrypt", "compress", "md5", "random_bytes", "sha", "sha1", "sha2",
    "statement_digest", "statement_digest_text", "uncompress", "uncompressed_length",
    // information about the session (not about other tenants)
    "benchmark", "connection_id", "current_role", "current_user", "database", "found_rows",
    "last_insert_id", "row_count", "schema", "session_user", "system_user", "user", "version",
    "icu_version",
    // miscellaneous
    "bin_to_uuid", "default", "inet_aton", "inet_ntoa", "inet6_aton", "inet6_ntoa",
    "is_ipv4", "is_ipv4_compat", "is_ipv4_mapped", "is_ipv6", "is_uuid", "name_const", "sleep",
    "uuid", "uuid_short", "uuid_to_bin", "values", "grouping", "match", "bit_count",
    // spatial (common subset)
    "st_astext", "st_asgeojson", "st_contains", "st_distance", "st_distance_sphere",
    "st_geomfromtext", "st_geomfromgeojson", "st_intersects", "st_srid", "st_x", "st_y",
    "st_within", "point", "linestring", "polygon",
];

pub fn is_builtin(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    BUILTINS.contains(&n.as_str())
}
