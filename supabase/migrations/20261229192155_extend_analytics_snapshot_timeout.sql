-- Derived snapshot tables now exceed 51k rows; allow 60s for the atomic
-- background-only replace_analytics_snapshot RPC without changing interactive
-- anon/authenticated statement timeouts.
ALTER FUNCTION public.replace_analytics_snapshot(jsonb, jsonb, jsonb)
    SET statement_timeout TO '60s';
NOTIFY pgrst, 'reload schema';
