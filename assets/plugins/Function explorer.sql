-- Largest functions first. Filter by current or suggested name.
SELECT va, name, instructions, suggestion, partial FROM functions
WHERE instr(lower(name), lower(:term)) OR instr(lower(suggestion), lower(:term))
ORDER BY instructions DESC, va
