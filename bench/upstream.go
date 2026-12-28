// Benchmark upstream: a minimal Go HTTP server used identically behind Caddy and edge.
//   GET /          -> "hello world"
//   GET /big?mb=N  -> N MiB streamed
package main

import (
	"net/http"
	"os"
	"strconv"
)

func main() {
	chunk := make([]byte, 64*1024)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			mb, _ := strconv.Atoi(r.URL.Query().Get("mb"))
			for i := 0; i < mb*16; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		w.Write([]byte("hello world"))
	})
	http.ListenAndServe("127.0.0.1:"+os.Args[1], nil)
}
