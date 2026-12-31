// Parity upstream: echoes what the proxy sent, so two proxies can be compared byte for byte.
//   /big?mb=N   N MiB streamed
//   /ws         WebSocket handshake check (101 when the Upgrade headers arrive)
//   anything    method, path, query, forwarded headers and body size, one per line
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
)

func main() {
	chunk := make([]byte, 64*1024)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			mb, _ := strconv.Atoi(r.URL.Query().Get("mb"))
			for i := 0; i < mb*16; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		case "/ws":
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				w.Header().Set("Upgrade", "websocket")
				w.Header().Set("Connection", "Upgrade")
				w.WriteHeader(101)
				return
			}
			w.WriteHeader(400)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var keys []string
		for k := range r.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		w.Header().Set("X-Upstream", os.Args[1])
		fmt.Fprintf(w, "%s %s ?%s body=%d\n", r.Method, r.URL.EscapedPath(), r.URL.RawQuery, len(body))
		for _, k := range keys {
			fmt.Fprintf(w, "%s: %s\n", k, strings.Join(r.Header[k], ","))
		}
	})
	http.ListenAndServe("127.0.0.1:"+os.Args[1], nil)
}
