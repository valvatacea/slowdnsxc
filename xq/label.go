package xq

// Label is the single DNS label placed immediately before the tunnel domain
// to mark XQ queries (sc-fast31).
const Label byte = '0'

// AppendLabel appends the XQ label "0" and then domain to labels.
func AppendLabel(labels, domain [][]byte) [][]byte {
	out := make([][]byte, 0, len(labels)+1+len(domain))
	out = append(out, labels...)
	out = append(out, []byte{Label})
	out = append(out, domain...)
	return out
}

// StripLabel reports whether prefix ends with the XQ label "0" and, if so,
// returns the prefix without that marker label.
func StripLabel(prefix [][]byte) ([][]byte, bool) {
	if len(prefix) == 0 {
		return nil, false
	}
	last := prefix[len(prefix)-1]
	if len(last) != 1 || last[0] != Label {
		return nil, false
	}
	return prefix[:len(prefix)-1], true
}
