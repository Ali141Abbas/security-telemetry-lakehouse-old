-- gold.fct_network_connections
-- Grain: one row per connection as logged by one host (Sysmon 3), linked to host,
-- user and technique. A connection between two monitored hosts is logged by both,
-- so it has two rows: outbound on one host, inbound on the other.
--
-- remote_ip is the other end as seen from host_id, so "did any host talk to this
-- address?" is one indexed lookup. Sysmon always records the initiator as the
-- source, so the other end is the destination when outbound and the source when inbound.
DROP TABLE IF EXISTS gold.fct_network_connections CASCADE;

CREATE TABLE gold.fct_network_connections AS
WITH connections AS (
    SELECT n.*,
           CASE WHEN n.is_outbound THEN n.destination_ip ELSE n.source_ip END AS remote_ip
    FROM silver.stg_network_connections n
)
SELECT
    c.raw_event_id                      AS connection_id,
    c.event_time,
    c.event_time::date                  AS event_date,
    h.host_id,
    u.user_id,
    m.technique_id,
    c.dataset_id,
    c.process_name,
    c.process_path,
    c.protocol,
    c.is_outbound,
    c.source_ip,
    c.source_port,
    c.destination_ip,
    c.destination_port,
    c.destination_hostname,
    c.remote_ip,
    -- Stricter than NOT is_internal_destination in silver: multicast, shared (CGNAT),
    -- unique-local and reserved addresses aren't internet hosts either.
    NOT (c.remote_ip <<= ANY (ARRAY[
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
        '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8']::inet[]))   AS is_public_remote
FROM connections c
JOIN gold.dim_hosts h                ON h.host_name = c.host
JOIN gold.dim_users u                ON u.account_name = c.user_key
JOIN bronze.raw_dataset_metadata m   ON m.dataset_id = c.dataset_id;

ALTER TABLE gold.fct_network_connections ADD PRIMARY KEY (connection_id);
ALTER TABLE gold.fct_network_connections ADD FOREIGN KEY (host_id) REFERENCES gold.dim_hosts (host_id);
ALTER TABLE gold.fct_network_connections ADD FOREIGN KEY (user_id) REFERENCES gold.dim_users (user_id);
ALTER TABLE gold.fct_network_connections ADD FOREIGN KEY (technique_id) REFERENCES gold.dim_techniques (technique_id);
CREATE INDEX ON gold.fct_network_connections (event_time);
CREATE INDEX ON gold.fct_network_connections (remote_ip);
