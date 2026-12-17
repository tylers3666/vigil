package event

import "time"

// Batch is the body an agent POSTs to the ingest service's /v1/events.
type Batch struct {
	Agent  string    `json:"agent"`
	SentAt time.Time `json:"sent_at"`
	Events []Event   `json:"events"`
}

// IngestResponse is what the ingest service returns for a batch.
type IngestResponse struct {
	Accepted   int         `json:"accepted"`   // newly stored
	Duplicates int         `json:"duplicates"` // already stored (same id and timestamp)
	Rejected   []Rejection `json:"rejected,omitempty"`
}

// Rejection explains why one event in a batch was refused.
type Rejection struct {
	Index int    `json:"index"`
	ID    string `json:"id,omitempty"`
	Error string `json:"error"`
}
