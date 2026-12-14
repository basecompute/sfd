-- 0005: drop the observation ordering indexes added in 0004. Forward-only.
--
-- Observations::find pins its plan to the window_end indexes (observations_by_window_end,
-- observation_entities_by_entity_window): a bounded lookback then reads only recent rows and
-- sorts them. With these ordering indexes present the planner preferred an ordered scan from
-- the oldest window, which grows with history; unused, they only cost writes.
DROP INDEX IF EXISTS observations_by_window_order;
DROP INDEX IF EXISTS observation_entities_by_entity_order;
