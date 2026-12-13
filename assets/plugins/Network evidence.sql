-- Search native and Android network observations. Try a domain in Filter.
SELECT file_offset, kind, value, evidence FROM findings
WHERE category = 'Network' AND instr(lower(value), lower(:term))
UNION ALL
SELECT NULL, item, value, source FROM android
WHERE category = 'Network' AND instr(lower(value), lower(:term))
ORDER BY value
