-- Find lines in the selected native function, including analyst edits.
SELECT va, line_number, code FROM pseudocode
WHERE instr(lower(code), lower(:term))
ORDER BY line_number
