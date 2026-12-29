-- Dedicated service_role RPC for day-partitioned analytics history reads.
-- Uses a 30s function-scoped statement_timeout so transient micro-instance I/O
-- spikes do not abort incremental cache refreshes into a 600k-row full read.
CREATE OR REPLACE FUNCTION public.analytics_history_day_page(
    p_start timestamp without time zone,
    p_end timestamp without time zone,
    p_after_at timestamp without time zone DEFAULT NULL,
    p_after_id text DEFAULT NULL,
    p_limit integer DEFAULT 1000
)
RETURNS TABLE (
    match_id character varying,
    player_tag character varying,
    match_at timestamp without time zone,
    mode character varying,
    map_id character varying,
    result character varying,
    hero_used character varying,
    allies text[],
    opponents text[],
    match_type text,
    battle_uid text
)
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
SET statement_timeout = '30s'
AS $$
DECLARE
    v_limit integer := greatest(1, least(coalesce(p_limit, 1000), 5000));
BEGIN
    IF p_start IS NULL OR p_end IS NULL THEN
        RAISE EXCEPTION 'p_start and p_end must not be null';
    END IF;

    IF p_after_at IS NULL THEN
        RETURN QUERY
        SELECT
            m.match_id,
            m.player_tag,
            m.match_at,
            m.mode,
            m.map_id,
            m.result,
            m.hero_used,
            m.allies,
            m.opponents,
            m.match_type,
            m.battle_uid
        FROM public.match_raw_history m
        WHERE m.match_at >= p_start
          AND m.match_at < p_end
        ORDER BY m.match_at ASC, m.match_id ASC
        LIMIT v_limit;
    ELSE
        RETURN QUERY
        SELECT
            m.match_id,
            m.player_tag,
            m.match_at,
            m.mode,
            m.map_id,
            m.result,
            m.hero_used,
            m.allies,
            m.opponents,
            m.match_type,
            m.battle_uid
        FROM public.match_raw_history m
        WHERE m.match_at >= p_after_at
          AND m.match_at < p_end
          AND (m.match_at > p_after_at OR m.match_id > coalesce(p_after_id, ''))
        ORDER BY m.match_at ASC, m.match_id ASC
        LIMIT v_limit;
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.analytics_history_day_page(
    timestamp without time zone,
    timestamp without time zone,
    timestamp without time zone,
    text,
    integer
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.analytics_history_day_page(
    timestamp without time zone,
    timestamp without time zone,
    timestamp without time zone,
    text,
    integer
) TO service_role;

NOTIFY pgrst, 'reload schema';
