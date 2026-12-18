-- Traffic metrics (spec admin-console-metrics.md): per-minute aggregates for
-- 7 days, from the gateway's Prometheus metrics read through the Admin API.

ALTER TABLE connections ADD COLUMN metrics_collect boolean NOT NULL DEFAULT true;

-- Last counters seen per gateway node, to compute increments between scrapes.
CREATE TABLE metric_state (
  connection_id uuid NOT NULL REFERENCES connections (id) ON DELETE CASCADE,
  node_id       text NOT NULL,
  ts            timestamptz NOT NULL,
  counters      jsonb NOT NULL,
  PRIMARY KEY (connection_id, node_id)
);

-- What the dashboard says about collection.
CREATE TABLE metric_status (
  connection_id uuid PRIMARY KEY REFERENCES connections (id) ON DELETE CASCADE,
  last_scrape   timestamptz,
  last_ok       timestamptz,
  series        integer,
  error         text
);

CREATE TABLE metric_requests (
  connection_id uuid NOT NULL REFERENCES connections (id) ON DELETE CASCADE,
  minute        timestamptz NOT NULL,
  service       text NOT NULL,
  route         text NOT NULL,
  consumer      text NOT NULL,
  cls           smallint NOT NULL,
  n             bigint NOT NULL,
  PRIMARY KEY (connection_id, minute, service, route, consumer, cls)
);

CREATE TABLE metric_bandwidth (
  connection_id uuid NOT NULL REFERENCES connections (id) ON DELETE CASCADE,
  minute        timestamptz NOT NULL,
  service       text NOT NULL,
  route         text NOT NULL,
  consumer      text NOT NULL,
  ingress       bigint NOT NULL,
  egress        bigint NOT NULL,
  PRIMARY KEY (connection_id, minute, service, route, consumer)
);

-- counts: requests per latency bucket (bounds in server/src/lib/metrics.ts).
CREATE TABLE metric_latency (
  connection_id uuid NOT NULL REFERENCES connections (id) ON DELETE CASCADE,
  minute        timestamptz NOT NULL,
  kind          text NOT NULL,
  service       text NOT NULL,
  route         text NOT NULL,
  counts        bigint[] NOT NULL,
  cnt           bigint NOT NULL,
  total_ms      double precision NOT NULL,
  PRIMARY KEY (connection_id, minute, kind, service, route)
);

-- Retention deletes by minute.
CREATE INDEX metric_requests_minute ON metric_requests (minute);
CREATE INDEX metric_bandwidth_minute ON metric_bandwidth (minute);
CREATE INDEX metric_latency_minute ON metric_latency (minute);
