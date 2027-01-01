package legacy

import (
	"encoding/hex"
	"hash"
	"net/http"

	old "crypto/md5"
)

// The algorithm is only visible by following the function value.
func number(build func() hash.Hash, name string) string {
	h := build()
	h.Write([]byte(name))
	return hex.EncodeToString(h.Sum(nil))
}

// Ticket answers with the number of one complaint.
func Ticket(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(number(old.New, r.URL.Query().Get("id"))))
}
