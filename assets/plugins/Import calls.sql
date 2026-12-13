-- Link direct call sites to indexed imports and their enclosing functions.
SELECT i.va, f.name, a.library, a.symbol FROM instructions i
JOIN imports a ON i.target = a.va
JOIN functions f ON f.va = i.function_va
WHERE i.flow = 'call' AND instr(lower(a.symbol), lower(:term))
ORDER BY a.library, a.symbol
