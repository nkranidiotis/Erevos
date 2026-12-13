-- Matching normalized fingerprints suggest similar code.
WITH repeated AS (
  SELECT fingerprint, count(*) AS copies FROM functions
  WHERE partial = 0 GROUP BY fingerprint HAVING count(*) > 1
)
SELECT f.va, f.name, r.copies, f.fingerprint FROM functions f
JOIN repeated r ON r.fingerprint = f.fingerprint
WHERE f.partial = 0 ORDER BY r.copies DESC, f.fingerprint
