-- Filter permissions, components, native libraries and DEX entries.
SELECT category, item, value, source FROM android
WHERE instr(lower(value), lower(:term)) OR instr(lower(item), lower(:term))
ORDER BY category, item
