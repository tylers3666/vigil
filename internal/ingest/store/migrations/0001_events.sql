-- Events, partitioned by day so old data can be dropped cheaply.
-- Common fields are columns for fast filtering; the full event is in doc.
CREATE TABLE events (
    id           uuid        NOT NULL,
    ts           timestamptz NOT NULL,
    received     timestamptz NOT NULL,
    agent        text        NOT NULL,
    source_type  text        NOT NULL,
    source_name  text        NOT NULL DEFAULT '',
    category     text        NOT NULL,
    action       text        NOT NULL,
    outcome      text        NOT NULL DEFAULT '',
    severity     smallint    NOT NULL DEFAULT 0,
    host         text        NOT NULL,
    user_name    text,
    src_ip       inet,
    dst_ip       inet,
    process_name text,
    message      text        NOT NULL DEFAULT '',
    doc          jsonb       NOT NULL,
    -- The partition key must be part of the primary key. Agents resend a
    -- batch with the same id and ts, so this also de-duplicates.
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

CREATE INDEX events_ts_idx              ON events (ts DESC, id DESC);
CREATE INDEX events_host_ts_idx         ON events (lower(host), ts DESC);
CREATE INDEX events_user_ts_idx         ON events (lower(user_name), ts DESC) WHERE user_name IS NOT NULL;
CREATE INDEX events_category_action_idx ON events (category, action, ts DESC);
CREATE INDEX events_src_ip_idx          ON events (src_ip, ts DESC) WHERE src_ip IS NOT NULL;
