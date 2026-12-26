-- Recovery journal records are independent of graph channel rows, which are
-- deleted in the same transaction that creates the journal entry.
CREATE TABLE graph_pending_local_edges (
    scid BLOB PRIMARY KEY,
    payload BLOB NOT NULL
);
