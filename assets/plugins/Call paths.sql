-- Inferred behavior only. Filter by API or route.
SELECT va, category, api, route, argument, value FROM paths
WHERE instr(lower(api), lower(:term)) OR instr(lower(route), lower(:term))
ORDER BY category, api
