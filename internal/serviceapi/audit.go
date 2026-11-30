package serviceapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

type AuditEvent struct {
	EventID           string    `json:"event_id"`
	Kind              string    `json:"kind"`
	PeerID            string    `json:"peer_node_id,omitempty"`
	OccurredAt        time.Time `json:"occurred_at"`
	SyncID            string    `json:"sync_id,omitempty"`
	AttemptID         string    `json:"attempt_id,omitempty"`
	PreviousAttemptID string    `json:"previous_attempt_id,omitempty"`
	Revision          string    `json:"endpoint_revision,omitempty"`
	PeerRevision      string    `json:"peer_endpoint_revision,omitempty"`
	Result            string    `json:"result,omitempty"`
	State             string    `json:"state,omitempty"`
	PreviousState     string    `json:"previous_state,omitempty"`
	Evidence          string    `json:"evidence,omitempty"`
	Handshake         time.Time `json:"handshake_at,omitzero"`
	Endpoint          string    `json:"endpoint,omitempty"`
	NodePublicKey     string    `json:"node_public_key,omitempty"`
	PeerPublicKey     string    `json:"peer_public_key,omitempty"`
}

func NewEventID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

type syncIDKey struct{}

func WithSyncID(ctx context.Context, syncID string) context.Context {
	return context.WithValue(ctx, syncIDKey{}, syncID)
}

func syncIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(syncIDKey{}).(string)
	return id
}

func (c *Client) ReportAudit(ctx context.Context, networkID, nodeID string, events []AuditEvent) error {
	_, err := c.ReportAuditBatch(ctx, networkID, nodeID, events)
	return err
}

func (c *Client) ReportAuditBatch(ctx context.Context, networkID, nodeID string, events []AuditEvent) (int, error) {
	path, err := nodeResource(networkID, nodeID, "audit-events")
	if err != nil {
		return 0, err
	}
	sent := 0
	for offset := 0; offset < len(events); offset += 128 {
		end := min(offset+128, len(events))
		data, err := json.Marshal(struct {
			Version int          `json:"version"`
			Events  []AuditEvent `json:"events"`
		}{1, events[offset:end]})
		if err != nil {
			return sent, err
		}
		if _, err := c.request(ctx, http.MethodPut, path, data); err != nil {
			return sent, err
		}
		sent = end
	}
	return sent, nil
}
