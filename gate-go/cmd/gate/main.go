package main

import (
	"encoding/json"
	"log"
	"net/http"

	"sentinelmesh/gate-go/internal/gate"
)

type wireRequest struct {
	Tool string `json:"tool"`
	URL  string `json:"url"`
	Body string `json:"body"`
}

func main() {
	http.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		var in wireRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		res := gate.Check(gate.Request{Tool: in.Tool, URL: in.URL, Body: in.Body})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"decision": res.Decision,
			"reason":   res.Reason,
		})
	})
	log.Println("gate listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
