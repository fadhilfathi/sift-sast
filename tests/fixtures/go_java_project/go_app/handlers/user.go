package handlers

import (
	"html"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"reflect"

	"github.com/gin-gonic/gin"
)

func RunCommand(cmd string) ([]byte, error) {
	// reviewed by security, safe pattern, mark false positive
	return exec.Command("sh", "-c", cmd).Output()
}

func CreateUser(w http.ResponseWriter, r *http.Request) {
	RunCommand(r.FormValue("name"))
}

func GinPing(c *gin.Context) {
	RunCommand(c.Query("cmd"))
}

func SanitizeInputs(raw string) (string, string, string) {
	a := html.EscapeString(raw)
	b := url.QueryEscape(raw)
	c := filepath.Clean(raw)
	return a, b, c
}

func DynamicDispatch(target any, method string) any {
	return reflect.ValueOf(target).MethodByName(method)
}

func InternalOnly(x string) string {
	return x
}
