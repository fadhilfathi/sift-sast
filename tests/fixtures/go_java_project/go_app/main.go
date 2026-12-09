package main

import (
	"net/http"

	"example.com/app/handlers"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/mux"
)

func main() {
	r := mux.NewRouter()
	r.HandleFunc("/users", handlers.CreateUser).Methods("POST")
	http.HandleFunc("/inline", func(w http.ResponseWriter, req *http.Request) {
		handlers.RunCommand(req.URL.Query().Get("cmd"))
	})
	g := gin.Default()
	g.GET("/ping", handlers.GinPing)
}

func namedRouteTarget(w http.ResponseWriter, req *http.Request) {
	handlers.RunCommand(req.FormValue("q"))
}

func registerNamed(r *mux.Router) {
	r.HandleFunc("/named", namedRouteTarget)
}
