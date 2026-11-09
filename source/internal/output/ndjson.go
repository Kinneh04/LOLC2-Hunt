package output

import (
	"encoding/json"
	"io"
	"sync"
)

const maxRecordBytes = 65536

type Writer struct {
	out io.Writer
	mu  sync.Mutex
}

func NewWriter(out io.Writer) *Writer {
	return &Writer{out: out}
}

func (w *Writer) WriteFinding(f CredentialFinding) error {
	f.SchemaVersion = SchemaVersion
	f.RecordType = RecordCredentialFinding
	return w.writeJSON(f)
}

func (w *Writer) WriteSummary(s RunSummary) error {
	s.SchemaVersion = SchemaVersion
	s.RecordType = RecordRunSummary
	return w.writeJSON(s)
}

func (w *Writer) WriteTimeline(t CommandTimeline) error {
	t.SchemaVersion = SchemaVersion
	t.RecordType = RecordCommandTimeline
	return w.writeJSON(t)
}

func (w *Writer) WriteDiagnostic(level, msg string) error {
	d := Diagnostic{
		SchemaVersion: SchemaVersion,
		RecordType:    RecordDiagnostic,
		Level:         level,
		Message:       msg,
	}
	return w.writeJSON(d)
}

func (w *Writer) writeJSON(v any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxRecordBytes {
		return io.ErrShortBuffer
	}
	_, err = w.out.Write(append(b, '\n'))
	return err
}
