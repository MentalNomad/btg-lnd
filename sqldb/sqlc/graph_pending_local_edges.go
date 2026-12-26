package sqlc

import "context"

// PendingLocalEdgeRow is independent of live graph channel foreign keys: a
// disconnected channel must remain recoverable after its graph row is deleted.
type PendingLocalEdgeRow struct {
	Scid    []byte
	Payload []byte
}

// PendingLocalEdgeQueries extends the generated query set for the graph
// recovery journal without modifying sqlc output.
type PendingLocalEdgeQueries interface {
	PutPendingLocalEdge(context.Context, []byte, []byte) error
	GetPendingLocalEdge(context.Context, []byte) ([]byte, error)
	ListPendingLocalEdges(context.Context) ([]PendingLocalEdgeRow, error)
	DeletePendingLocalEdge(context.Context, []byte) error
}

func (q *Queries) PutPendingLocalEdge(ctx context.Context,
	scid, payload []byte) error {

	_, err := q.db.ExecContext(ctx, `
		INSERT INTO graph_pending_local_edges (scid, payload)
		VALUES ($1, $2)
		ON CONFLICT (scid) DO UPDATE SET payload = EXCLUDED.payload`,
		scid, payload,
	)
	return err
}

func (q *Queries) GetPendingLocalEdge(ctx context.Context,
	scid []byte) ([]byte, error) {

	var payload []byte
	err := q.db.QueryRowContext(ctx, `
		SELECT payload FROM graph_pending_local_edges WHERE scid = $1`,
		scid,
	).Scan(&payload)
	return payload, err
}

func (q *Queries) ListPendingLocalEdges(ctx context.Context) (
	[]PendingLocalEdgeRow, error) {

	rows, err := q.db.QueryContext(ctx, `
		SELECT scid, payload FROM graph_pending_local_edges ORDER BY scid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []PendingLocalEdgeRow
	for rows.Next() {
		var row PendingLocalEdgeRow
		if err := rows.Scan(&row.Scid, &row.Payload); err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func (q *Queries) DeletePendingLocalEdge(ctx context.Context,
	scid []byte) error {

	_, err := q.db.ExecContext(ctx, `
		DELETE FROM graph_pending_local_edges WHERE scid = $1`, scid)
	return err
}
