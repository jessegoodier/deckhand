// fake-aws serves internal/fakeaws, to try the broker on a local cluster without an AWS account: every sign-in succeeds,
// and the credentials it gives work nowhere. Not in any image.
package main

import (
	"log"
	"net/http"
	"time"

	"aws-credential-broker/internal/fakeaws"
)

func main() {
	s := &http.Server{Addr: ":8080", Handler: &fakeaws.AWS{Approved: true}, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(s.ListenAndServe())
}
