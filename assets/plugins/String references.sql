-- Search indexed text. Double-click to inspect its original bytes.
SELECT file_offset, encoding, value FROM strings
WHERE instr(lower(value), lower(:term))
ORDER BY file_offset
