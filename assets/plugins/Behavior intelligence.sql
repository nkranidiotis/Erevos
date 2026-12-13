SELECT va, file_offset, basis, category, interpretation, caveat
FROM intelligence
WHERE instr(lower(category), lower(:term)) OR instr(lower(interpretation), lower(:term))
   OR instr(lower(basis), lower(:term)) OR instr(lower(caveat), lower(:term))
