-- The tables and trigger function of tmd-kit replica. Setup creates the
-- triggers themselves, as they depend on the service's tables.

-- +goose Up
CREATE TABLE replica_state (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    role        text   NOT NULL CHECK (role IN ('source', 'cache')),
    -- What Setup installed: a change starts a new epoch.
    schema      text   NOT NULL,
    -- The database cluster and database of a source. Transaction IDs mean
    -- nothing in another one, so a source restored there starts a new epoch.
    origin      text   NOT NULL DEFAULT '',
    -- NULL on a cache that has not loaded a snapshot yet.
    epoch       uuid,
    position    bigint NOT NULL DEFAULT 0,
    -- SHA-256 of the payload at position; empty at position 0.
    hash        bytea  NOT NULL DEFAULT '',
    -- The pg_snapshot the loaded snapshot was read in (caches).
    pg_snapshot text   NOT NULL DEFAULT '',
    -- When a cache last held everything the source had.
    synced_at   timestamptz
);

-- Changes captured by the triggers, not in the log yet.
CREATE TABLE replica_pending (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tx         xid8 NOT NULL DEFAULT pg_current_xact_id(),
    table_name text NOT NULL,
    op         text NOT NULL CHECK (op IN ('upsert', 'delete', 'truncate')),
    -- The whole row for an upsert, the key columns for a delete.
    row        jsonb
);

-- The log: signed batches, kept as signed so caches can pass them on.
CREATE TABLE replica_batches (
    position   bigint PRIMARY KEY,
    payload    bytea NOT NULL,
    signature  bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE replica_snapshots (
    id          uuid PRIMARY KEY,
    position    bigint NOT NULL,
    is_complete boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE replica_snapshot_chunks (
    snapshot_id uuid NOT NULL REFERENCES replica_snapshots (id) ON DELETE CASCADE,
    index       bigint NOT NULL,
    payload     bytea NOT NULL,
    signature   bytea NOT NULL,
    PRIMARY KEY (snapshot_id, index)
);

-- replica_capture records a row change of the table in replica_pending. Its
-- argument is {"key": [columns], "omit_column": name, "omit_values": [text]}.
-- A row that starts to be omitted is recorded as deleted.
-- +goose StatementBegin
CREATE FUNCTION replica_capture() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    cfg constant jsonb := TG_ARGV[0]::jsonb;
    old_row jsonb;
    new_row jsonb;
    old_key jsonb;
    new_key jsonb;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        INSERT INTO replica_pending (table_name, op) VALUES (TG_TABLE_NAME, 'truncate');
        RETURN NULL;
    END IF;

    IF TG_OP <> 'INSERT' THEN
        old_row := to_jsonb(OLD);
        IF cfg ? 'omit_column' AND cfg -> 'omit_values' ? (old_row ->> (cfg ->> 'omit_column')) THEN
            old_row := NULL;
        END IF;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        new_row := to_jsonb(NEW);
        IF cfg ? 'omit_column' AND cfg -> 'omit_values' ? (new_row ->> (cfg ->> 'omit_column')) THEN
            new_row := NULL;
        END IF;
    END IF;

    IF old_row IS NOT DISTINCT FROM new_row THEN
        RETURN NULL;
    END IF;

    IF old_row IS NOT NULL THEN
        SELECT jsonb_object_agg(k, old_row -> k) INTO old_key FROM jsonb_array_elements_text(cfg -> 'key') k;
        IF new_row IS NOT NULL THEN
            SELECT jsonb_object_agg(k, new_row -> k) INTO new_key FROM jsonb_array_elements_text(cfg -> 'key') k;
        END IF;
        IF new_key IS DISTINCT FROM old_key THEN
            INSERT INTO replica_pending (table_name, op, row) VALUES (TG_TABLE_NAME, 'delete', old_key);
        END IF;
    END IF;
    IF new_row IS NOT NULL THEN
        INSERT INTO replica_pending (table_name, op, row) VALUES (TG_TABLE_NAME, 'upsert', new_row);
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION replica_capture() CASCADE;
DROP TABLE replica_snapshot_chunks;
DROP TABLE replica_snapshots;
DROP TABLE replica_batches;
DROP TABLE replica_pending;
DROP TABLE replica_state;
