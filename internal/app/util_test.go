package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
)

func nopCloser(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }

func newGet(path string) *http.Request { return httptest.NewRequest("GET", path, nil) }
