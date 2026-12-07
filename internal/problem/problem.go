// Package problem writes RFC 9457 problem details, as the TMD services
// answer errors.
package problem

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// ContentType is the media type of problem details.
const ContentType = "application/problem+json"

// Details is an RFC 9457 problem details object.
type Details struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// Write aborts c with a problem details response.
func Write(c *gin.Context, status int, detail string) {
	c.Header("Content-Type", ContentType)
	c.AbortWithStatusJSON(status, Details{
		Type: "about:blank", Title: http.StatusText(status), Status: status, Detail: detail, Instance: c.Request.URL.Path,
	})
}
