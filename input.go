package comsarif

import "io"

// The JSON decoder can discard an error returned alongside data. Remember
// the error so a final partial read cannot make a failed input look valid.
type inputReader struct {
	src io.Reader
	err error
}

func (r *inputReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.src.Read(p)
	r.err = err
	return n, r.err
}
