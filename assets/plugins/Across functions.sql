-- Search inferred arguments and return values. Double-click to open the call.
SELECT b.va, f.name AS caller, coalesce(g.name, a.symbol) AS callee,
       b.role, b.expression, b.bits, b.origin
FROM bindings b
JOIN functions f ON f.va = b.caller
LEFT JOIN functions g ON g.va = b.target
LEFT JOIN imports a ON a.va = b.target
WHERE instr(lower(b.expression), lower(:term))
   OR instr(lower(f.name), lower(:term))
   OR instr(lower(coalesce(g.name, a.symbol)), lower(:term))
ORDER BY b.va, b.role
