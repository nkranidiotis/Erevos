-- Results from the last local YARA scan.
SELECT file_offset, rule, identifier, size FROM yara
WHERE instr(lower(rule), lower(:term))
ORDER BY rule, file_offset
